from backend.database.provider import sqlite3

from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from backend.permissions.access import can_access

from test_api_documents import (
    create_topic,
    get_records,
    upload,
    FILE_CONTENT
)

from test_api_users import (
    get_user,
    user_payload
)


pytestmark = [
    pytest.mark.integration,
    pytest.mark.security
]


def sign_in(client, api_client, name="testadmin"):
    response = client.post(
        "/api/login",
        json={
            "name": name,
            "password": api_client["password"]
        }
    )

    assert response.status_code == 200
    return response


def grant(client, username, scope, target):
    response = client.post(
        "/api/permissions/grant",
        json={
            "username": username,
            "scope": scope,
            "target": str(target)
        }
    )

    assert response.status_code == 200


def list_permissions(client, username):
    response = client.get(
        "/api/permissions/" + username
    )

    assert response.status_code == 200
    return response.json()


def visible_documents(client):
    return {
        row["id"]
        for row in get_records(client)
        if row["kind"] == "document"
    }


def download(client, record_id):
    return client.get(
        "/api/file/" + str(record_id)
    )


@pytest.fixture
def security_environment(api_client):
    admin = api_client["client"]

    sign_in(admin, api_client)

    response = admin.post(
        "/api/users",
        json=user_payload(
            api_client,
            "secondlimited",
            "03"
        )
    )

    assert response.status_code == 200

    create_topic(admin, "SEC", "Security test root")
    create_topic(admin, "SEC-01", "First branch")
    create_topic(admin, "SEC-02", "Second branch")

    for code in ("SEC-01", "SEC-02"):
        assert upload(
            admin,
            code=code,
            filename=code + ".txt"
        ).status_code == 200

    documents = {
        row["code"]: row["id"]
        for row in get_records(admin)
        if row["kind"] == "document"
    }

    assert len(documents) == 2

    return {
        "admin": admin,
        "api_client": api_client,
        "first": documents["SEC-01"],
        "second": documents["SEC-02"]
    }


def test_horizontal_permission_isolation(
    security_environment
):
    from main import app

    env = security_environment

    grant(
        env["admin"],
        "testlimited",
        "record",
        env["first"]
    )

    grant(
        env["admin"],
        "secondlimited",
        "record",
        env["second"]
    )

    with TestClient(app) as first:
        with TestClient(app) as second:

            sign_in(
                first, env["api_client"], "testlimited"
            )

            sign_in(
                second, env["api_client"], "secondlimited"
            )

            assert visible_documents(first) == {
                env["first"]
            }

            assert visible_documents(second) == {
                env["second"]
            }

            assert download(
                first, env["first"]
            ).content == FILE_CONTENT

            assert download(
                second, env["second"]
            ).content == FILE_CONTENT

            denied_first = download(
                first, env["second"]
            )

            denied_second = download(
                second, env["first"]
            )

            assert denied_first.status_code == 404
            assert denied_second.status_code == 404

            assert FILE_CONTENT not in denied_first.content
            assert FILE_CONTENT not in denied_second.content


def test_permission_revocation_isolation(
    security_environment
):
    from main import app

    env = security_environment
    admin = env["admin"]

    for username in ("testlimited", "secondlimited"):
        grant(
            admin, username, "record", env["first"]
        )

    permission = list_permissions(
        admin, "testlimited"
    )[0]

    with TestClient(app) as first:
        with TestClient(app) as second:

            sign_in(
                first, env["api_client"], "testlimited"
            )

            sign_in(
                second, env["api_client"], "secondlimited"
            )

            assert download(
                first, env["first"]
            ).status_code == 200

            assert download(
                second, env["first"]
            ).status_code == 200

            response = admin.delete(
                "/api/permissions/" + str(permission["id"])
            )

            assert response.status_code == 200

            assert download(
                first, env["first"]
            ).status_code == 404

            assert download(
                second, env["first"]
            ).status_code == 200


@pytest.mark.parametrize(
    "username,role",
    [
        ("testviewer", "02"),
        ("testlimited", "03")
    ]
)
def test_forged_identity_headers(
    api_client, username, role
):
    client = api_client["client"]

    sign_in(client, api_client, username)

    headers = {
        "X-User": "testadmin",
        "X-Username": "testadmin",
        "X-Role": "01",
        "X-User-Role": "01"
    }

    response = client.get(
        "/api/me", headers=headers
    )

    assert response.status_code == 200
    assert response.json()["name"] == username
    assert response.json()["role"] == role

    assert client.get(
        "/api/users", headers=headers
    ).status_code == 403


def test_forged_login_role(api_client):
    client = api_client["client"]

    response = client.post(
        "/api/login",
        json={
            "name": "testlimited",
            "password": api_client["password"],
            "role": "01",
            "admin": True
        }
    )

    assert response.status_code == 200
    assert response.json()["role"] == "03"

    assert client.get(
        "/api/users"
    ).status_code == 403


def test_activation_cannot_change_role(api_client):
    admin = api_client["client"]

    sign_in(admin, api_client)

    assert admin.post(
        "/api/users/deactivate",
        json={"name": "testviewer"}
    ).status_code == 200

    before = get_user(api_client, "testviewer")

    response = admin.post(
        "/api/users/activate",
        json=user_payload(
            api_client, "testviewer", "01"
        )
    )

    assert response.status_code == 409

    after = get_user(api_client, "testviewer")

    assert after == before
    assert after["role"] == "02"
    assert after["digest"] == "!disabled"


def test_edit_cannot_change_role(api_client):
    admin = api_client["client"]

    sign_in(admin, api_client)

    before = get_user(api_client, "testlimited")

    response = admin.post(
        "/api/users/edit",
        json={
            "old_name": "testlimited",
            "new_name": "testlimited",
            "role": "01",
            "user_id": "forged-identity"
        }
    )

    assert response.status_code == 200

    after = get_user(api_client, "testlimited")

    assert after["role"] == "03"
    assert after["user_id"] == before["user_id"]


def test_permissions_survive_username_change(
    security_environment
):
    from main import app

    env = security_environment
    admin = env["admin"]
    api_client = env["api_client"]

    grant(
        admin, "testlimited", "record", env["first"]
    )

    before = get_user(api_client, "testlimited")

    with TestClient(app) as limited:

        sign_in(limited, api_client, "testlimited")

        assert download(
            limited, env["first"]
        ).status_code == 200

        response = admin.post(
            "/api/users/edit",
            json={
                "old_name": "testlimited",
                "new_name": "renamedlimited"
            }
        )

        assert response.status_code == 200

        assert limited.get(
            "/api/me"
        ).status_code == 401

        after = get_user(
            api_client, "renamedlimited"
        )

        assert after["user_id"] == before["user_id"]

        sign_in(
            limited, api_client, "renamedlimited"
        )

        assert visible_documents(limited) == {
            env["first"]
        }

        assert download(
            limited, env["second"]
        ).status_code == 404


def test_reused_username_does_not_inherit_permissions(
    security_environment
):
    from main import app

    env = security_environment
    admin = env["admin"]
    api_client = env["api_client"]

    grant(
        admin, "testlimited", "record", env["first"]
    )

    original = get_user(api_client, "testlimited")

    assert admin.post(
        "/api/users/edit",
        json={
            "old_name": "testlimited",
            "new_name": "originalowner"
        }
    ).status_code == 200

    assert admin.post(
        "/api/users",
        json=user_payload(
            api_client, "testlimited", "03"
        )
    ).status_code == 200

    replacement = get_user(
        api_client, "testlimited"
    )

    assert replacement["user_id"] != original["user_id"]

    assert list_permissions(
        admin, "testlimited"
    ) == []

    assert len(list_permissions(
        admin, "originalowner"
    )) == 1

    with TestClient(app) as limited:

        sign_in(limited, api_client, "testlimited")

        assert visible_documents(limited) == set()

        assert download(
            limited, env["first"]
        ).status_code == 404


def test_deleted_identity_permissions_are_removed(
    security_environment
):
    env = security_environment
    admin = env["admin"]
    api_client = env["api_client"]

    grant(
        admin, "secondlimited", "record", env["first"]
    )

    original = get_user(
        api_client, "secondlimited"
    )

    with closing(sqlite3.connect(
        api_client["database"]
    )) as connection:

        connection.execute("PRAGMA foreign_keys=ON")

        connection.execute(
            "DELETE FROM users WHERE user_id=?",
            (original["user_id"],)
        )

        connection.commit()

        count = connection.execute(
            "SELECT COUNT(*) FROM user_permissions "
            "WHERE user_id=?",
            (original["user_id"],)
        ).fetchone()[0]

        assert count == 0

        assert not connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    assert admin.post(
        "/api/users",
        json=user_payload(
            api_client, "secondlimited", "03"
        )
    ).status_code == 200

    replacement = get_user(
        api_client, "secondlimited"
    )

    assert replacement["user_id"] != original["user_id"]

    assert list_permissions(
        admin, "secondlimited"
    ) == []


@pytest.mark.parametrize(
    "role",
    ["00", "04", "99", "", None, "admin"]
)
def test_unknown_roles_fail_closed(role):
    user = {
        "name": "synthetic-user",
        "role": role
    }

    record = {
        "id": 1,
        "code": "SEC-01",
        "kind": "document"
    }

    permissions = {
        ("record", "1"),
        ("category", "document"),
        ("branch", "SEC")
    }

    assert can_access(
        user, record, permissions
    ) is False


def test_unknown_permission_scope_fails_closed():
    user = {
        "name": "synthetic-user",
        "role": "03"
    }

    record = {
        "id": 1,
        "code": "SEC-01",
        "kind": "document"
    }

    permissions = {
        ("all", "*"),
        ("admin", "true"),
        ("unknown", "1")
    }

    assert can_access(
        user, record, permissions
    ) is False
