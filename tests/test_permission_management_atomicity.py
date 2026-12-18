from contextlib import closing
from importlib import import_module

import pytest

from backend.database.db import db


permissions_module = import_module(
    "backend.permissions.routes"
)

auth_module = import_module(
    "backend.authentication.auth"
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.security
]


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

    response = client.post(
        "/api/records",
        json={
            "code": "ATOMICPERM",
            "title": "Atomic Permission Root",
            "kind": "topic"
        }
    )

    assert response.status_code == 200

    response = client.post(
        "/api/records",
        json={
            "code": "ATOMICPERM",
            "title": "Atomic Permission Document",
            "kind": "document"
        }
    )

    assert response.status_code == 200

    with closing(db(database)) as connection:

        record = connection.execute(
            "SELECT id FROM records "
            "WHERE code=? AND kind=?",
            ("ATOMICPERM", "document")
        ).fetchone()

        assert record is not None

        record_id = record["id"]

    admin_cookies = dict(client.cookies)

    client.cookies.clear()

    response = client.post(
        "/api/login",
        json={
            "name": "testlimited",
            "password": password
        }
    )

    assert response.status_code == 200

    limited_cookies = dict(client.cookies)

    client.cookies.clear()
    client.cookies.update(admin_cookies)

    return {
        "client": client,
        "database": database,
        "record_id": record_id,
        "admin_cookies": admin_cookies,
        "limited_cookies": limited_cookies,
        "targets": {
            "category": "document",
            "branch": "ATOMICPERM",
            "record": str(record_id)
        }
    }


def snapshot(database):

    with closing(db(database)) as connection:

        return {
            "permissions": [
                tuple(row)
                for row in connection.execute(
                    "SELECT * FROM user_permissions "
                    "ORDER BY id"
                )
            ],
            "audit": [
                tuple(row)
                for row in connection.execute(
                    "SELECT * FROM audit_logs "
                    "ORDER BY event_id"
                )
            ],
            "users": [
                tuple(row)
                for row in connection.execute(
                    "SELECT * FROM users ORDER BY name"
                )
            ],
            "records": [
                tuple(row)
                for row in connection.execute(
                    "SELECT * FROM records ORDER BY id"
                )
            ]
        }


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


def permission_payload(environment, scope):

    return {
        "username": "testlimited",
        "scope": scope,
        "target": environment["targets"][scope]
    }


def list_permissions(environment):

    response = environment["client"].get(
        "/api/permissions/testlimited"
    )

    assert response.status_code == 200

    return response.json()


def grant_permission(environment, scope):

    response = environment["client"].post(
        "/api/permissions/grant",
        json=permission_payload(environment, scope)
    )

    assert response.status_code == 200

    matches = [
        item
        for item in list_permissions(environment)
        if item["scope"] == scope
        and item["target"] == environment["targets"][scope]
    ]

    assert len(matches) == 1

    return matches[0]["id"]


def visible_to_limited(environment):

    client = environment["client"]

    client.cookies.clear()

    client.cookies.update(
        environment["limited_cookies"]
    )

    try:

        response = client.get("/api/records")

        assert response.status_code == 200

        return {
            item["id"]
            for item in response.json()
        }

    finally:

        client.cookies.clear()

        client.cookies.update(
            environment["admin_cookies"]
        )


def inject_audit_failure(
    patch,
    before,
    expected_action,
    failure_stage,
    expected_permission_count
):

    original_log_event = permissions_module.log_event

    calls = []

    def failing_audit(connection, *args, **kwargs):

        assert connection.in_transaction

        assert kwargs["module"] == "permissions"

        assert kwargs["action"] == expected_action

        calls.append(kwargs["action"])

        count = connection.execute(
            "SELECT COUNT(*) FROM user_permissions"
        ).fetchone()[0]

        assert count == expected_permission_count

        if failure_stage == "after-audit":

            original_log_event(
                connection,
                *args,
                **kwargs
            )

            assert connection.in_transaction

            audit_count = connection.execute(
                "SELECT COUNT(*) FROM audit_logs"
            ).fetchone()[0]

            assert audit_count == len(before["audit"]) + 1

        raise InjectedAuditError(
            "forced permission audit failure"
        )

    patch.setattr(
        permissions_module,
        "log_event",
        failing_audit
    )

    return calls


@pytest.mark.parametrize(
    "scope",
    ["category", "branch", "record"]
)
@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
def test_permission_grant_atomicity(
    environment,
    monkeypatch,
    scope,
    failure_stage
):

    client = environment["client"]
    database = environment["database"]
    record_id = environment["record_id"]

    assert record_id not in visible_to_limited(
        environment
    )

    before = snapshot(database)

    sessions_before = session_identity_snapshot()

    with monkeypatch.context() as patch:

        calls = inject_audit_failure(
            patch,
            before,
            "PERMISSION_GRANTED",
            failure_stage,
            len(before["permissions"]) + 1
        )

        with pytest.raises(
            InjectedAuditError,
            match="forced permission audit failure"
        ):

            client.post(
                "/api/permissions/grant",
                json=permission_payload(
                    environment,
                    scope
                )
            )

    assert calls == ["PERMISSION_GRANTED"]

    assert snapshot(database) == before

    assert session_identity_snapshot() == sessions_before

    assert list_permissions(environment) == []

    assert record_id not in visible_to_limited(
        environment
    )

    assert_integrity(database)

    # Retry after removing the injected failure.

    grant_permission(environment, scope)

    after = snapshot(database)

    assert len(after["permissions"]) == (
        len(before["permissions"]) + 1
    )

    assert len(after["audit"]) == (
        len(before["audit"]) + 1
    )

    assert after["users"] == before["users"]
    assert after["records"] == before["records"]

    assert record_id in visible_to_limited(
        environment
    )

    assert_integrity(database)


@pytest.mark.parametrize(
    "scope",
    ["category", "branch", "record"]
)
@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
def test_permission_revoke_atomicity(
    environment,
    monkeypatch,
    scope,
    failure_stage
):

    client = environment["client"]
    database = environment["database"]
    record_id = environment["record_id"]

    permission_id = grant_permission(
        environment,
        scope
    )

    assert record_id in visible_to_limited(
        environment
    )

    before = snapshot(database)

    sessions_before = session_identity_snapshot()

    endpoint = (
        f"/api/permissions/{permission_id}"
    )

    with monkeypatch.context() as patch:

        calls = inject_audit_failure(
            patch,
            before,
            "PERMISSION_REVOKED",
            failure_stage,
            len(before["permissions"]) - 1
        )

        with pytest.raises(
            InjectedAuditError,
            match="forced permission audit failure"
        ):

            client.delete(endpoint)

    assert calls == ["PERMISSION_REVOKED"]

    assert snapshot(database) == before

    assert session_identity_snapshot() == sessions_before

    permissions = list_permissions(environment)

    assert len(permissions) == 1

    assert permissions[0]["id"] == permission_id

    assert record_id in visible_to_limited(
        environment
    )

    assert_integrity(database)

    # Retry after removing the injected failure.

    response = client.delete(endpoint)

    assert response.status_code == 200

    after = snapshot(database)

    assert len(after["permissions"]) == (
        len(before["permissions"]) - 1
    )

    assert len(after["audit"]) == (
        len(before["audit"]) + 1
    )

    assert after["users"] == before["users"]
    assert after["records"] == before["records"]

    assert record_id not in visible_to_limited(
        environment
    )

    assert_integrity(database)


@pytest.mark.parametrize(
    "scope",
    ["category", "branch", "record"]
)
def test_duplicate_grant_is_atomic_noop(
    environment,
    monkeypatch,
    scope
):

    client = environment["client"]
    database = environment["database"]

    permission_id = grant_permission(
        environment,
        scope
    )

    before = snapshot(database)

    def forbidden_audit(*args, **kwargs):

        pytest.fail(
            "Duplicate grant unexpectedly wrote audit"
        )

    monkeypatch.setattr(
        permissions_module,
        "log_event",
        forbidden_audit
    )

    response = client.post(
        "/api/permissions/grant",
        json=permission_payload(
            environment,
            scope
        )
    )

    assert response.status_code == 200

    assert snapshot(database) == before

    permissions = list_permissions(environment)

    assert len(permissions) == 1

    assert permissions[0]["id"] == permission_id

    assert environment["record_id"] in (
        visible_to_limited(environment)
    )

    assert_integrity(database)


@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
def test_failed_revoke_preserves_other_permissions(
    environment,
    monkeypatch,
    failure_stage
):

    client = environment["client"]
    database = environment["database"]

    category_id = grant_permission(
        environment,
        "category"
    )

    branch_id = grant_permission(
        environment,
        "branch"
    )

    record_permission_id = grant_permission(
        environment,
        "record"
    )

    before = snapshot(database)

    with monkeypatch.context() as patch:

        calls = inject_audit_failure(
            patch,
            before,
            "PERMISSION_REVOKED",
            failure_stage,
            len(before["permissions"]) - 1
        )

        with pytest.raises(InjectedAuditError):

            client.delete(
                f"/api/permissions/{branch_id}"
            )

    assert calls == ["PERMISSION_REVOKED"]

    assert snapshot(database) == before

    assert {
        item["id"]
        for item in list_permissions(environment)
    } == {
        category_id,
        branch_id,
        record_permission_id
    }

    response = client.delete(
        f"/api/permissions/{branch_id}"
    )

    assert response.status_code == 200

    assert {
        item["id"]
        for item in list_permissions(environment)
    } == {
        category_id,
        record_permission_id
    }

    # Remaining grants must still authorize access.

    assert environment["record_id"] in (
        visible_to_limited(environment)
    )

    assert_integrity(database)


def test_missing_permission_revoke_preserves_database(
    environment,
    monkeypatch
):

    client = environment["client"]
    database = environment["database"]

    before = snapshot(database)

    def forbidden_audit(*args, **kwargs):

        pytest.fail(
            "Missing permission unexpectedly wrote audit"
        )

    monkeypatch.setattr(
        permissions_module,
        "log_event",
        forbidden_audit
    )

    response = client.delete(
        "/api/permissions/999999"
    )

    assert response.status_code == 404

    assert snapshot(database) == before

    assert_integrity(database)


def session_identity_snapshot():
    from backend.authentication.sessions import session_manager

    return {
        key: (record.user_id, record.created_at)
        for key, record in session_manager.snapshot().items()
    }

