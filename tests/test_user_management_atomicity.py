from backend.database.provider import sqlite3
from contextlib import closing
from importlib import import_module

import pytest

from backend.database.db import db


users_module = import_module(
    "backend.authentication.users"
)

auth_module = import_module(
    "backend.authentication.auth"
)

pytestmark = pytest.mark.integration

NEW_PASSWORD = "Atomicity-Test-Password-2026"


class InjectedAuditError(RuntimeError):
    pass


@pytest.fixture
def environment(api_client):

    client = api_client["client"]
    database = api_client["database"]
    password = api_client["password"]

    response = client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": password
        }
    )

    assert response.status_code == 200

    with db(database) as connection:

        connection.execute(
            "INSERT INTO users(name,role,salt,digest,"
            "full_name,department) VALUES (?,?,?,?,?,?)",
            (
                "atomicdisabled",
                "02",
                "",
                "!disabled",
                "Disabled Test User",
                "Testing"
            )
        )

    return {
        "client": client,
        "database": database,
        "password": password
    }


def snapshot(database):

    with closing(db(database)) as connection:

        users = [
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM users ORDER BY name"
            )
        ]

        audit = [
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM audit_logs ORDER BY event_id"
            )
        ]

        permissions = [
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM user_permissions ORDER BY id"
            )
        ]

        return {
            "users": users,
            "audit": audit,
            "permissions": permissions
        }


def get_user(database, name):

    with closing(db(database)) as connection:

        row = connection.execute(
            "SELECT * FROM users WHERE name=?",
            (name,)
        ).fetchone()

        return dict(row) if row else None


def assert_integrity(database):

    with closing(db(database)) as connection:

        assert [
            tuple(row)
            for row in connection.execute(
                "PRAGMA integrity_check"
            )
        ] == [("ok",)]

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []


OPERATIONS = [
    (
        "/api/users",
        {
            "name": "atomicnewuser",
            "password": NEW_PASSWORD,
            "role": "02",
            "full_name": "Atomic New User",
            "department": "Testing"
        },
        "USER_CREATED"
    ),
    (
        "/api/users/activate",
        {
            "name": "atomicdisabled",
            "password": NEW_PASSWORD,
            "role": "02"
        },
        "USER_ACTIVATED"
    ),
    (
        "/api/users/edit",
        {
            "old_name": "testviewer",
            "new_name": "atomicrenamed",
            "full_name": "Changed Name",
            "department": "Changed Department"
        },
        "USER_UPDATED"
    ),
    (
        "/api/users/deactivate",
        {
            "name": "testviewer"
        },
        "USER_DEACTIVATED"
    ),
    (
        "/api/users/reset-password",
        {
            "name": "testviewer",
            "password": NEW_PASSWORD
        },
        "PASSWORD_RESET"
    )
]


@pytest.mark.parametrize(
    "endpoint,payload,expected_action",
    OPERATIONS,
    ids=[
        "create",
        "activate",
        "edit",
        "deactivate",
        "reset-password"
    ]
)
@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
def test_user_mutation_is_atomic_on_audit_failure(
    environment,
    monkeypatch,
    endpoint,
    payload,
    expected_action,
    failure_stage
):

    client = environment["client"]
    database = environment["database"]

    before = snapshot(database)
    sessions_before = session_identity_snapshot()

    original_log_event = users_module.log_event

    calls = []

    def failing_audit(connection, *args, **kwargs):

        assert connection.in_transaction

        assert kwargs["action"] == expected_action

        calls.append(kwargs["action"])

        if failure_stage == "after-audit":

            original_log_event(
                connection,
                *args,
                **kwargs
            )

            assert connection.in_transaction

            assert connection.execute(
                "SELECT COUNT(*) FROM audit_logs"
            ).fetchone()[0] == len(before["audit"]) + 1

        raise InjectedAuditError(
            "forced user audit failure"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            users_module,
            "log_event",
            failing_audit
        )

        with pytest.raises(
            InjectedAuditError,
            match="forced user audit failure"
        ):

            client.post(endpoint, json=payload)

    assert calls == [expected_action]

    assert snapshot(database) == before

    assert session_identity_snapshot() == sessions_before

    assert_integrity(database)

    assert client.get(
        "/api/me"
    ).status_code == 200

    # Retry after removing the injected failure.
    response = client.post(endpoint, json=payload)

    assert response.status_code == 200

    after = snapshot(database)

    assert after["users"] != before["users"]

    assert len(after["audit"]) == len(before["audit"]) + 1

    assert_integrity(database)


def test_failed_create_does_not_leave_user(
    environment,
    monkeypatch
):

    client = environment["client"]
    database = environment["database"]

    def fail(*args, **kwargs):

        raise InjectedAuditError("create failure")

    monkeypatch.setattr(
        users_module,
        "log_event",
        fail
    )

    with pytest.raises(InjectedAuditError):

        client.post(
            "/api/users",
            json={
                "name": "atomicnewuser",
                "password": NEW_PASSWORD,
                "role": "02"
            }
        )

    assert get_user(
        database,
        "atomicnewuser"
    ) is None


def test_failed_activation_preserves_disabled_account(
    environment,
    monkeypatch
):

    client = environment["client"]
    database = environment["database"]

    before = get_user(
        database,
        "atomicdisabled"
    )

    assert before["digest"] == "!disabled"

    def fail(*args, **kwargs):

        raise InjectedAuditError("activation failure")

    monkeypatch.setattr(
        users_module,
        "log_event",
        fail
    )

    with pytest.raises(InjectedAuditError):

        client.post(
            "/api/users/activate",
            json={
                "name": "atomicdisabled",
                "password": NEW_PASSWORD,
                "role": "02"
            }
        )

    assert get_user(
        database,
        "atomicdisabled"
    ) == before


@pytest.mark.parametrize(
    "endpoint,payload",
    [
        (
            "/api/users/edit",
            {
                "old_name": "testviewer",
                "new_name": "atomicrenamed"
            }
        ),
        (
            "/api/users/deactivate",
            {"name": "testviewer"}
        ),
        (
            "/api/users/reset-password",
            {
                "name": "testviewer",
                "password": NEW_PASSWORD
            }
        )
    ],
    ids=["edit", "deactivate", "reset-password"]
)
def test_failed_mutation_preserves_existing_session(
    environment,
    monkeypatch,
    endpoint,
    payload
):

    client = environment["client"]
    database = environment["database"]

    password = environment["password"]

    admin_cookies = dict(client.cookies)

    client.cookies.clear()

    response = client.post(
        "/api/login",
        json={
            "name": "testviewer",
            "password": password
        }
    )

    assert response.status_code == 200

    viewer_cookies = dict(client.cookies)

    client.cookies.clear()
    client.cookies.update(admin_cookies)

    before = get_user(database, "testviewer")

    sessions_before = session_identity_snapshot()

    def fail(*args, **kwargs):

        raise InjectedAuditError(
            "session preservation failure"
        )

    monkeypatch.setattr(
        users_module,
        "log_event",
        fail
    )

    with pytest.raises(InjectedAuditError):

        client.post(endpoint, json=payload)

    assert get_user(database, "testviewer") == before

    assert session_identity_snapshot() == sessions_before

    client.cookies.clear()
    client.cookies.update(viewer_cookies)

    response = client.get("/api/me")

    assert response.status_code == 200
    assert response.json()["name"] == "testviewer"

    assert_integrity(database)


def test_failed_password_reset_preserves_old_password(
    environment,
    monkeypatch
):

    client = environment["client"]
    database = environment["database"]

    before = get_user(database, "testviewer")

    def fail(*args, **kwargs):

        raise InjectedAuditError("password reset failure")

    monkeypatch.setattr(
        users_module,
        "log_event",
        fail
    )

    with pytest.raises(InjectedAuditError):

        client.post(
            "/api/users/reset-password",
            json={
                "name": "testviewer",
                "password": NEW_PASSWORD
            }
        )

    after = get_user(database, "testviewer")

    assert after["salt"] == before["salt"]
    assert after["digest"] == before["digest"]

    client.cookies.clear()

    response = client.post(
        "/api/login",
        json={
            "name": "testviewer",
            "password": NEW_PASSWORD
        }
    )

    assert response.status_code == 401

    response = client.post(
        "/api/login",
        json={
            "name": "testviewer",
            "password": environment["password"]
        }
    )

    assert response.status_code == 200

    assert_integrity(database)


def session_identity_snapshot():
    from backend.authentication.sessions import session_manager

    return {
        key: (record.user_id, record.created_at)
        for key, record in session_manager.snapshot().items()
    }

