from contextlib import closing
from importlib import import_module

import pytest

from backend.database.db import db
from backend.authentication.auth import sessions


documents = import_module(
    "backend.documents.routes"
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.security,
]

CONTENT = b"AERONEX RBAC V2 synthetic document."


def upload(client, title):

    return client.post(
        "/api/upload",
        data={
            "code": "RBACSESSION",
            "title": title,
            "kind": "document",
        },
        files={
            "file": (
                "session.txt",
                CONTENT,
                "text/plain",
            )
        },
    )


@pytest.fixture
def environment(api_client):

    client = api_client["client"]

    response = client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": api_client["password"],
        },
    )

    assert response.status_code == 200

    response = client.post(
        "/api/records",
        json={
            "code": "RBACSESSION",
            "title": "Session Test Root",
            "kind": "topic",
        },
    )

    assert response.status_code == 200

    assert upload(
        client,
        "Existing Document",
    ).status_code == 200

    response = client.get("/api/records")

    assert response.status_code == 200

    record = next(
        item for item in response.json()
        if item["title"] == "Existing Document"
    )

    response = client.post(
        "/api/permissions/grant",
        json={
            "username": "testlimited",
            "scope": "record",
            "target": str(record["id"]),
        },
    )

    assert response.status_code == 200

    return {
        **api_client,
        "record_id": record["id"],
    }


def snapshot(environment):

    with closing(
        db(environment["database"])
    ) as connection:

        result = {}

        for table, order in (
            ("records", "id"),
            ("user_permissions", "id"),
        ):

            result[table] = [
                tuple(row)
                for row in connection.execute(
                    f"SELECT * FROM {table} ORDER BY {order}"
                )
            ]

        result["successful_document_audit"] = [
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM audit_logs "
                "WHERE module=? AND result=? "
                "ORDER BY event_id",
                ("documents", "success"),
            )
        ]

    result["files"] = {
        path.relative_to(
            environment["files"]
        ).as_posix(): path.read_bytes()
        for path in environment["files"].rglob("*")
        if path.is_file()
    }

    return result


def assert_integrity(environment):

    with closing(
        db(environment["database"])
    ) as connection:

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []


def perform_operation(environment, operation):

    client = environment["client"]

    if operation == "create":

        return client.post(
            "/api/records",
            json={
                "code": "RBACSESSION-01",
                "title": "New Session Record",
                "kind": "topic",
            },
        )

    if operation == "upload":

        return upload(
            client,
            "New Session Document",
        )

    if operation == "delete":

        return client.delete(
            "/api/records/"
            + str(environment["record_id"])
        )

    if operation == "list":

        return client.get("/api/records")

    raise AssertionError(
        f"Unknown operation: {operation}"
    )


@pytest.mark.parametrize(
    "operation",
    ["create", "upload", "delete", "list"],
)
@pytest.mark.parametrize(
    "scenario,expected_status",
    [
        ("revoked", 401),
        ("viewer", 403),
        ("limited", 403),
        ("disabled", 401),
        ("deleted", 401),
    ],
)
def test_stale_document_authorization(
    environment,
    monkeypatch,
    operation,
    scenario,
    expected_status,
):

    if scenario == "deleted":

        from backend.authentication.auth import save_user

        temporary_name = "rbac_delete_admin"

        with closing(
            db(environment["database"])
        ) as connection:

            assert connection.execute(
                "PRAGMA foreign_keys"
            ).fetchone()[0] == 1

            save_user(
                connection,
                temporary_name,
                environment["password"],
                "01",
            )

            connection.commit()

            temporary_actor = connection.execute(
                "SELECT user_id, name, role FROM users "
                "WHERE name=?",
                (temporary_name,),
            ).fetchone()

            assert temporary_actor is not None
            assert temporary_actor["role"] == "01"

            temporary_id = temporary_actor["user_id"]

            assert temporary_id

            assert connection.execute(
                "SELECT COUNT(*) FROM user_permissions "
                "WHERE user_id=? OR granted_by=?",
                (temporary_id, temporary_id),
            ).fetchone()[0] == 0

            assert connection.execute(
                "SELECT COUNT(*) FROM s1000d_validation "
                "WHERE validated_by=?",
                (temporary_id,),
            ).fetchone()[0] == 0

        login_response = environment["client"].post(
            "/api/login",
            json={
                "name": temporary_name,
                "password": environment["password"],
            },
        )

        assert login_response.status_code == 200

        assert login_response.json()["name"] == temporary_name

        assert login_response.json()["role"] == "01"

    before = snapshot(environment)

    original_auth = documents.auth

    original_authorize = (
        documents.authorize_transaction
    )

    authentication_calls = []
    transaction_calls = []

    def invalidate_after_auth(req, *args, **kwargs):

        actor = original_auth(
            req,
            *args,
            **kwargs,
        )

        assert actor["role"] == "01"

        user_id = actor["user_id"]

        token = req.cookies.get("session", "")

        assert token
        assert sessions.resolve(
            token,
            touch=False,
        ) is not None

        authentication_calls.append(user_id)

        if scenario == "revoked":

            sessions.revoke(token)

            assert sessions.resolve(
                token,
                touch=False,
            ) is None

        else:

            with closing(
                db(environment["database"])
            ) as connection:

                if scenario in ("viewer", "limited"):

                    role = (
                        "02"
                        if scenario == "viewer"
                        else "03"
                    )

                    cursor = connection.execute(
                        "UPDATE users SET role=? "
                        "WHERE user_id=?",
                        (role, user_id),
                    )

                elif scenario == "disabled":

                    cursor = connection.execute(
                        "UPDATE users SET digest=? "
                        "WHERE user_id=?",
                        ("!disabled", user_id),
                    )

                elif scenario == "deleted":

                    assert user_id == temporary_id

                    assert actor["name"] == temporary_name

                    assert connection.execute(
                        "PRAGMA foreign_keys"
                    ).fetchone()[0] == 1

                    cursor = connection.execute(
                        "DELETE FROM users "
                        "WHERE user_id=?",
                        (user_id,),
                    )

                    assert connection.execute(
                        "SELECT COUNT(*) FROM users "
                        "WHERE user_id=?",
                        (user_id,),
                    ).fetchone()[0] == 0

                else:

                    raise AssertionError(scenario)

                assert cursor.rowcount == 1

                connection.commit()

        return actor

    def track_transaction(
        connection,
        req,
        actor,
        *,
        admin=False,
    ):

        assert connection.in_transaction

        assert actor["role"] == "01"

        assert admin == (operation != "list")

        transaction_calls.append(
            actor["user_id"]
        )

        return original_authorize(
            connection,
            req,
            actor,
            admin=admin,
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            documents,
            "auth",
            invalidate_after_auth,
        )

        patch.setattr(
            documents,
            "authorize_transaction",
            track_transaction,
        )

        response = perform_operation(
            environment,
            operation,
        )

    assert len(authentication_calls) == 1

    assert transaction_calls == authentication_calls

    assert response.status_code == expected_status

    if scenario == "deleted":

        with closing(
            db(environment["database"])
        ) as connection:

            assert connection.execute(
                "PRAGMA foreign_keys"
            ).fetchone()[0] == 1

            assert connection.execute(
                "SELECT COUNT(*) FROM users "
                "WHERE user_id=?",
                (temporary_id,),
            ).fetchone()[0] == 0

            assert connection.execute(
                "SELECT COUNT(*) FROM users "
                "WHERE name=?",
                ("testadmin",),
            ).fetchone()[0] == 1

    assert b"Existing Document" not in response.content

    assert CONTENT not in response.content

    assert snapshot(environment) == before

    assert_integrity(environment)


@pytest.mark.parametrize(
    "operation",
    ["create", "upload", "delete", "list"],
)
def test_valid_document_session_control(
    environment,
    operation,
):

    before = snapshot(environment)

    response = perform_operation(
        environment,
        operation,
    )

    assert response.status_code == 200

    after = snapshot(environment)

    if operation == "list":

        assert after == before

        assert any(
            item["title"] == "Existing Document"
            for item in response.json()
        )

    elif operation == "create":

        assert len(after["records"]) == (
            len(before["records"]) + 1
        )

        assert after["files"] == before["files"]

        assert after["user_permissions"] == (
            before["user_permissions"]
        )

    elif operation == "upload":

        assert len(after["records"]) == (
            len(before["records"]) + 1
        )

        assert len(after["files"]) == (
            len(before["files"]) + 1
        )

        for name, content in before["files"].items():

            assert after["files"][name] == content

        assert after["user_permissions"] == (
            before["user_permissions"]
        )

    elif operation == "delete":

        assert len(after["records"]) == (
            len(before["records"]) - 1
        )

        assert len(after["user_permissions"]) == (
            len(before["user_permissions"]) - 1
        )

        # Preserve current physical-file retention policy.
        assert after["files"] == before["files"]

    if operation != "list":

        assert len(
            after["successful_document_audit"]
        ) == (
            len(before["successful_document_audit"]) + 1
        )

    assert_integrity(environment)
