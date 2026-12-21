from backend.database.provider import sqlite3
import secrets

from contextlib import closing

import pytest
from fastapi.testclient import TestClient


pytestmark = pytest.mark.integration


def login(client, api_client, name="testadmin", password=None):

    return client.post(
        "/api/login",
        json={
            "name": name,
            "password": (
                api_client["password"]
                if password is None else password
            )
        }
    )


@pytest.fixture
def admin(api_client):

    client = api_client["client"]

    assert login(client, api_client).status_code == 200

    return client


def user_payload(api_client, name="newuser", role="02"):

    return {
        "name": name,
        "role": role,
        "password": api_client["password"],
        "full_name": "Synthetic Test User",
        "department": "Engineering"
    }


def get_user(api_client, name):

    with closing(sqlite3.connect(
        api_client["database"]
    )) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute(
            "SELECT * FROM users WHERE name=?",
            (name,)
        ).fetchone()

        return dict(row) if row else None


def test_list_users(admin):

    response = admin.get("/api/users")

    assert response.status_code == 200

    users = {
        item["name"]: item["role"]
        for item in response.json()
    }

    assert users == {
        "testadmin": "01",
        "testviewer": "02",
        "testlimited": "03"
    }


def test_user_list_sensitive_fields(admin):

    response = admin.get("/api/users")

    assert response.status_code == 200

    forbidden = {
        "password", "salt", "digest", "token", "session"
    }

    for user in response.json():
        assert forbidden.isdisjoint(user)


@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_create_user(admin, api_client, role):

    payload = user_payload(api_client, role=role)

    response = admin.post("/api/users", json=payload)

    assert response.status_code == 200

    user = get_user(api_client, "newuser")

    assert user is not None
    assert user["role"] == role
    assert user["full_name"] == payload["full_name"]
    assert user["department"] == payload["department"]
    assert user["user_id"]
    assert user["salt"]
    assert user["digest"] != payload["password"]
    assert user["digest"] != "!disabled"

    with TestClient(admin.app) as other:

        response = login(other, api_client, "newuser")

        assert response.status_code == 200
        assert response.json()["role"] == role


def test_duplicate_username(admin, api_client):

    payload = user_payload(api_client, "testviewer")

    assert admin.post(
        "/api/users", json=payload
    ).status_code == 409


def test_case_insensitive_duplicate(admin, api_client):

    payload = user_payload(api_client, "TESTVIEWER")

    assert admin.post(
        "/api/users", json=payload
    ).status_code == 409


def test_invalid_role(admin, api_client):

    payload = user_payload(api_client, role="99")

    assert admin.post(
        "/api/users", json=payload
    ).status_code == 400

    assert get_user(api_client, "newuser") is None


def test_short_password(admin, api_client):

    payload = user_payload(api_client)
    payload["password"] = "123"

    assert admin.post(
        "/api/users", json=payload
    ).status_code == 400

    assert get_user(api_client, "newuser") is None


def test_invalid_username(admin, api_client):

    payload = user_payload(api_client, "invalid user!")

    assert admin.post(
        "/api/users", json=payload
    ).status_code == 400


def test_edit_user(admin, api_client):

    response = admin.post(
        "/api/users/edit",
        json={
            "old_name": "testviewer",
            "new_name": "updatedviewer",
            "full_name": "Updated Test User",
            "department": "Research"
        }
    )

    assert response.status_code == 200
    assert response.json()["name"] == "updatedviewer"

    assert get_user(api_client, "testviewer") is None

    user = get_user(api_client, "updatedviewer")

    assert user["full_name"] == "Updated Test User"
    assert user["department"] == "Research"
    assert user["role"] == "02"


def test_edit_preserves_user_id(admin, api_client):

    before = get_user(api_client, "testviewer")

    response = admin.post(
        "/api/users/edit",
        json={
            "old_name": "testviewer",
            "new_name": "updatedviewer",
            "full_name": before["full_name"],
            "department": before["department"]
        }
    )

    assert response.status_code == 200

    after = get_user(api_client, "updatedviewer")

    for field in ("user_id", "role", "salt", "digest"):
        assert after[field] == before[field]


def test_edit_duplicate_username(admin):

    response = admin.post(
        "/api/users/edit",
        json={
            "old_name": "testviewer",
            "new_name": "testlimited"
        }
    )

    assert response.status_code == 409


def test_edit_missing_user(admin):

    response = admin.post(
        "/api/users/edit",
        json={
            "old_name": "missinguser",
            "new_name": "updateduser"
        }
    )

    assert response.status_code == 404


def test_deactivate_user(admin, api_client):

    response = admin.post(
        "/api/users/deactivate",
        json={"name": "testviewer"}
    )

    assert response.status_code == 200

    assert get_user(
        api_client, "testviewer"
    )["digest"] == "!disabled"

    with TestClient(admin.app) as other:

        assert login(
            other, api_client, "testviewer"
        ).status_code == 401


def test_deactivation_revokes_session(admin, api_client):

    with TestClient(admin.app) as other:

        assert login(
            other, api_client, "testviewer"
        ).status_code == 200

        assert other.get("/api/me").status_code == 200

        assert admin.post(
            "/api/users/deactivate",
            json={"name": "testviewer"}
        ).status_code == 200

        assert other.get("/api/me").status_code == 401


def test_cannot_deactivate_self(admin, api_client):

    response = admin.post(
        "/api/users/deactivate",
        json={"name": "testadmin"}
    )

    assert response.status_code == 400

    assert get_user(
        api_client, "testadmin"
    )["digest"] != "!disabled"

    assert admin.get("/api/me").status_code == 200


def test_deactivate_inactive_user(admin):

    payload = {"name": "testviewer"}

    assert admin.post(
        "/api/users/deactivate", json=payload
    ).status_code == 200

    assert admin.post(
        "/api/users/deactivate", json=payload
    ).status_code == 409


def test_activate_user(admin, api_client):

    assert admin.post(
        "/api/users/deactivate",
        json={"name": "testviewer"}
    ).status_code == 200

    payload = user_payload(
        api_client, "testviewer", "02"
    )

    assert admin.post(
        "/api/users/activate", json=payload
    ).status_code == 200

    assert get_user(
        api_client, "testviewer"
    )["digest"] != "!disabled"

    with TestClient(admin.app) as other:

        assert login(
            other, api_client, "testviewer"
        ).status_code == 200


def test_activate_active_user(admin, api_client):

    payload = user_payload(
        api_client, "testviewer", "02"
    )

    assert admin.post(
        "/api/users/activate", json=payload
    ).status_code == 409


def test_reset_password(admin, api_client):

    before = get_user(api_client, "testviewer")

    password = secrets.token_urlsafe(24)

    response = admin.post(
        "/api/users/reset-password",
        json={
            "name": "testviewer",
            "password": password
        }
    )

    assert response.status_code == 200

    after = get_user(api_client, "testviewer")

    assert after["digest"] != before["digest"]
    assert after["salt"] != before["salt"]
    assert after["user_id"] == before["user_id"]

    with TestClient(admin.app) as other:

        assert login(
            other, api_client, "testviewer"
        ).status_code == 401

        assert login(
            other, api_client, "testviewer", password
        ).status_code == 200


def test_password_reset_revokes_session(admin, api_client):

    with TestClient(admin.app) as other:

        assert login(
            other, api_client, "testviewer"
        ).status_code == 200

        assert admin.post(
            "/api/users/reset-password",
            json={
                "name": "testviewer",
                "password": secrets.token_urlsafe(24)
            }
        ).status_code == 200

        assert other.get("/api/me").status_code == 401


def test_reset_inactive_user(admin, api_client):

    assert admin.post(
        "/api/users/deactivate",
        json={"name": "testviewer"}
    ).status_code == 200

    response = admin.post(
        "/api/users/reset-password",
        json={
            "name": "testviewer",
            "password": secrets.token_urlsafe(24)
        }
    )

    assert response.status_code == 409

    assert get_user(
        api_client, "testviewer"
    )["digest"] == "!disabled"


def test_reset_missing_user(admin):

    response = admin.post(
        "/api/users/reset-password",
        json={
            "name": "missinguser",
            "password": secrets.token_urlsafe(24)
        }
    )

    assert response.status_code == 404


def test_rename_revokes_session(admin, api_client):

    with TestClient(admin.app) as other:

        assert login(
            other, api_client, "testviewer"
        ).status_code == 200

        assert admin.post(
            "/api/users/edit",
            json={
                "old_name": "testviewer",
                "new_name": "updatedviewer"
            }
        ).status_code == 200

        assert other.get("/api/me").status_code == 401

        assert login(
            other, api_client, "updatedviewer"
        ).status_code == 200


@pytest.mark.security
@pytest.mark.parametrize("name", [
    "testviewer",
    "testlimited"
])
@pytest.mark.parametrize("method,endpoint", [
    ("GET", "/api/users"),
    ("POST", "/api/users"),
    ("POST", "/api/users/activate"),
    ("POST", "/api/users/edit"),
    ("POST", "/api/users/deactivate"),
    ("POST", "/api/users/reset-password")
])
def test_non_admin_user_management_denied(
    api_client, name, method, endpoint
):

    client = api_client["client"]

    assert login(
        client, api_client, name
    ).status_code == 200

    payload = user_payload(
        api_client, "testviewer", "02"
    )

    payload.update({
        "old_name": "testviewer",
        "new_name": "unauthorizedname"
    })

    before = get_user(api_client, "testviewer")

    if method == "GET":
        response = client.get(endpoint)
    else:
        response = client.post(endpoint, json=payload)

    assert response.status_code == 403

    assert get_user(
        api_client, "testviewer"
    ) == before

    assert get_user(
        api_client, "unauthorizedname"
    ) is None
