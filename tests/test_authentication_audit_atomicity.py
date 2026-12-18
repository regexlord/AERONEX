from contextlib import closing
from importlib import import_module

import pytest

from backend.database.db import db

auth_module = import_module(
    "backend.authentication.auth"
)

pytestmark = pytest.mark.integration

SCENARIOS = [
    ("valid-login", "LOGIN", "success", 200),
    ("wrong-password", "LOGIN_FAILED", "failed", 401),
    ("unknown-user", "LOGIN_FAILED", "failed", 401),
    ("disabled-user", "LOGIN_DENIED", "denied", 401),
    ("invalid-session", "SESSION_INVALID", "denied", 401),
    ("access-denied", "ACCESS_DENIED", "denied", 403),
    ("logout", "LOGOUT", "success", 200)
]


class InjectedAuditError(RuntimeError):
    pass


def snapshot(environment):

    with closing(db(environment["database"])) as connection:

        return {
            table: [
                tuple(row)
                for row in connection.execute(
                    f'SELECT * FROM "{table}" ORDER BY rowid'
                )
            ]
            for table in [
                "users",
                "audit_logs",
                "records",
                "user_permissions"
            ]
        }


def assert_integrity(environment):

    with closing(db(environment["database"])) as connection:

        assert [
            tuple(row)
            for row in connection.execute(
                "PRAGMA integrity_check"
            )
        ] == [("ok",)]

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []


def login(environment, name, password=None):

    return environment["client"].post(
        "/api/login",
        json={
            "name": name,
            "password": (
                environment["password"]
                if password is None
                else password
            )
        }
    )


def prepare(environment, scenario):

    client = environment["client"]

    if scenario == "disabled-user":

        with db(environment["database"]) as connection:

            connection.execute(
                "UPDATE users SET digest='!disabled' "
                "WHERE name='testviewer'"
            )

    elif scenario == "access-denied":

        assert login(
            environment,
            "testviewer"
        ).status_code == 200

    elif scenario == "logout":

        assert login(
            environment,
            "testadmin"
        ).status_code == 200

    elif scenario == "invalid-session":

        client.cookies.set(
            "session",
            "invalid-atomicity-token"
        )


def perform(environment, scenario):

    client = environment["client"]

    if scenario == "valid-login":

        return login(environment, "testadmin")

    if scenario == "wrong-password":

        return login(
            environment,
            "testadmin",
            "incorrect-atomicity-password"
        )

    if scenario == "unknown-user":

        return login(
            environment,
            "nonexistent_atomicity_user"
        )

    if scenario == "disabled-user":

        return login(environment, "testviewer")

    if scenario == "invalid-session":

        return client.get("/api/me")

    if scenario == "access-denied":

        return client.get("/api/users")

    if scenario == "logout":

        return client.post("/api/logout")

    raise AssertionError("Unknown scenario")


@pytest.mark.parametrize(
    "scenario,action,result,status",
    SCENARIOS
)
def test_authentication_audit_persistence(
    api_client,
    scenario,
    action,
    result,
    status
):

    prepare(api_client, scenario)

    before = snapshot(api_client)

    sessions_before = session_identity_snapshot()

    response = perform(api_client, scenario)

    assert response.status_code == status

    after = snapshot(api_client)

    assert len(after["audit_logs"]) == (
        len(before["audit_logs"]) + 1
    )

    for table in [
        "users",
        "records",
        "user_permissions"
    ]:

        assert after[table] == before[table]

    with closing(db(api_client["database"])) as connection:

        rows = connection.execute(
            "SELECT module,action,result "
            "FROM audit_logs ORDER BY rowid"
        ).fetchall()

        assert tuple(rows[-1]) == (
            "authentication",
            action,
            result
        )

    if scenario == "valid-login":

        assert len(session_identity_snapshot()) == (
            len(sessions_before) + 1
        )

        token = api_client["client"].cookies.get(
            "session"
        )

        from backend.authentication.sessions import session_manager

        record = session_manager.resolve(token, touch=False)

        assert record is not None

        with closing(db(api_client["database"])) as connection:
            expected_user = connection.execute(
                "SELECT user_id FROM users WHERE name=?",
                ("testadmin",)
            ).fetchone()

        assert expected_user is not None
        assert record.user_id == expected_user["user_id"]

        import hashlib

        key = hashlib.sha256(token.encode("ascii")).hexdigest()

        current = session_identity_snapshot()

        assert token not in current
        assert key in current

        assert {
            k: v for k, v in current.items() if k != key
        } == sessions_before

    elif scenario == "logout":

        assert len(session_identity_snapshot()) == (
            len(sessions_before) - 1
        )

        assert api_client["client"].cookies.get(
            "session"
        ) is None

        assert api_client["client"].get(
            "/api/me"
        ).status_code == 401

    else:

        assert session_identity_snapshot() == (
            sessions_before
        )

    assert_integrity(api_client)


@pytest.mark.parametrize(
    "scenario,action,result,status",
    SCENARIOS
)
@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
def test_authentication_audit_rollback(
    api_client,
    monkeypatch,
    scenario,
    action,
    result,
    status,
    failure_stage
):

    prepare(api_client, scenario)

    before = snapshot(api_client)

    sessions_before = session_identity_snapshot()

    cookies_before = dict(
        api_client["client"].cookies
    )

    original = auth_module.log_event

    calls = []

    def failing_audit(connection, *args, **kwargs):

        assert connection.in_transaction

        assert kwargs["module"] == (
            "authentication"
        )

        assert kwargs["action"] == action

        assert kwargs["result"] == result

        calls.append(action)

        if failure_stage == "after-audit":

            original(connection, *args, **kwargs)

            assert connection.in_transaction

            assert connection.execute(
                "SELECT COUNT(*) FROM audit_logs"
            ).fetchone()[0] == (
                len(before["audit_logs"]) + 1
            )

        raise InjectedAuditError(
            "forced authentication audit failure"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            auth_module,
            "log_event",
            failing_audit
        )

        with pytest.raises(
            InjectedAuditError,
            match="forced authentication audit failure"
        ):

            perform(api_client, scenario)

    assert calls == [action]

    assert snapshot(api_client) == before

    assert dict(
        api_client["client"].cookies
    ) == cookies_before

    if scenario == "logout":

        # Current policy: server-side session is
        # removed before audit persistence.

        expected = dict(sessions_before)

        token = cookies_before["session"]

        expected.pop(__import__("hashlib").sha256(token.encode("ascii")).hexdigest())

        assert session_identity_snapshot() == expected

        # A stale cookie cannot restore the session.

        response = api_client["client"].get(
            "/api/me"
        )

        assert response.status_code == 401

    else:

        assert session_identity_snapshot() == (
            sessions_before
        )

        # Retry must succeed or return the original
        # expected authentication rejection.

        response = perform(
            api_client,
            scenario
        )

        assert response.status_code == status

        after = snapshot(api_client)

        assert len(after["audit_logs"]) == (
            len(before["audit_logs"]) + 1
        )

    assert_integrity(api_client)


def test_failed_login_audit_does_not_create_session(
    api_client,
    monkeypatch
):

    before = snapshot(api_client)

    sessions_before = session_identity_snapshot()

    def failing_audit(connection, *args, **kwargs):

        assert connection.in_transaction

        raise InjectedAuditError(
            "forced login audit failure"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            auth_module,
            "log_event",
            failing_audit
        )

        with pytest.raises(InjectedAuditError):

            login(api_client, "testadmin")

    assert snapshot(api_client) == before

    assert session_identity_snapshot() == sessions_before

    assert api_client["client"].cookies.get(
        "session"
    ) is None

    assert api_client["client"].get(
        "/api/me"
    ).status_code == 401

    assert login(
        api_client,
        "testadmin"
    ).status_code == 200

    assert_integrity(api_client)


def test_repeated_denied_requests_preserve_audit(
    api_client
):

    before = snapshot(api_client)

    for _ in range(3):

        response = api_client["client"].get(
            "/api/me"
        )

        assert response.status_code == 401

    after = snapshot(api_client)

    assert len(after["audit_logs"]) == (
        len(before["audit_logs"]) + 3
    )

    with closing(db(api_client["database"])) as connection:

        rows = connection.execute(
            "SELECT event_id,action,result "
            "FROM audit_logs ORDER BY rowid"
        ).fetchall()[-3:]

        assert len({
            row[0] for row in rows
        }) == 3

        assert all(
            row[1] == "SESSION_INVALID"
            and row[2] == "denied"
            for row in rows
        )

    assert_integrity(api_client)


def test_password_verification_outside_write_transaction(
    api_client,
    monkeypatch
):

    original_db = auth_module.db
    original_digest = auth_module.digest

    connections = []
    calls = []

    def tracked_db(*args, **kwargs):

        connection = original_db(*args, **kwargs)

        connections.append(connection)

        return connection

    def tracked_digest(*args, **kwargs):

        assert connections

        assert not connections[-1].in_transaction

        calls.append(True)

        return original_digest(*args, **kwargs)

    monkeypatch.setattr(
        auth_module,
        "db",
        tracked_db
    )

    monkeypatch.setattr(
        auth_module,
        "digest",
        tracked_digest
    )

    assert login(
        api_client,
        "testadmin"
    ).status_code == 200

    assert calls == [True]

    assert_integrity(api_client)


def session_identity_snapshot():
    from backend.authentication.sessions import session_manager

    return {
        key: (record.user_id, record.created_at)
        for key, record in session_manager.snapshot().items()
    }

