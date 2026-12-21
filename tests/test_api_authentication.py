from backend.database.provider import sqlite3

from contextlib import closing

import pytest


pytestmark = pytest.mark.integration


def login(api_client, name="testadmin", password=None):

    if password is None:
        password = api_client["password"]

    return api_client["client"].post(
        "/api/login",
        json={
            "name": name,
            "password": password
        }
    )


@pytest.mark.parametrize("name,role", [
    ("testadmin", "01"),
    ("testviewer", "02"),
    ("testlimited", "03")
])
def test_valid_login(api_client, name, role):

    response = login(api_client, name)

    assert response.status_code == 200
    assert response.json()["name"] == name
    assert response.json()["role"] == role

    me = api_client["client"].get("/api/me")

    assert me.status_code == 200
    assert me.json()["name"] == name
    assert me.json()["role"] == role


def test_wrong_password(api_client):

    response = login(
        api_client,
        password="incorrect-test-password"
    )

    assert response.status_code == 401
    assert not api_client["client"].cookies.get("session")


def test_unknown_user(api_client):

    response = login(api_client, "unknown-test-user")

    assert response.status_code == 401
    assert not api_client["client"].cookies.get("session")


def test_case_insensitive_login(api_client):

    response = login(api_client, "TESTADMIN")

    assert response.status_code == 200
    assert response.json()["name"] == "testadmin"


def test_disabled_account(api_client):

    with closing(sqlite3.connect(
        api_client["database"]
    )) as connection:

        connection.execute(
            "UPDATE users SET digest=? WHERE name=?",
            ("!disabled", "testviewer")
        )

        connection.commit()

    response = login(api_client, "testviewer")

    assert response.status_code == 401
    assert not api_client["client"].cookies.get("session")


def test_missing_password(api_client):

    response = api_client["client"].post(
        "/api/login",
        json={"name": "testadmin"}
    )

    assert response.status_code == 422


def test_missing_username(api_client):

    response = api_client["client"].post(
        "/api/login",
        json={"password": api_client["password"]}
    )

    assert response.status_code == 422


def test_invalid_session_token(api_client):

    client = api_client["client"]

    client.cookies.set(
        "session",
        "invalid-test-session-token"
    )

    response = client.get("/api/me")

    assert response.status_code == 401


def test_unauthenticated_identity(api_client):

    response = api_client["client"].get("/api/me")

    assert response.status_code == 401


def test_session_cookie_httponly(api_client):

    response = login(api_client)

    assert response.status_code == 200

    cookie = response.headers["set-cookie"].lower()

    assert "httponly" in cookie


def test_session_cookie_samesite(api_client):

    response = login(api_client)

    assert response.status_code == 200

    cookie = response.headers["set-cookie"].lower()

    assert "samesite=strict" in cookie


def test_logout(api_client):

    assert login(api_client).status_code == 200

    client = api_client["client"]

    response = client.post("/api/logout")

    assert response.status_code == 200
    assert not client.cookies.get("session")


def test_access_after_logout(api_client):

    assert login(api_client).status_code == 200

    client = api_client["client"]

    assert client.post("/api/logout").status_code == 200

    assert client.get("/api/me").status_code == 401


def test_revoked_session_replay(api_client):

    assert login(api_client).status_code == 200

    client = api_client["client"]

    old_token = client.cookies.get("session")

    assert old_token

    assert client.post("/api/logout").status_code == 200

    client.cookies.clear()

    client.cookies.set("session", old_token)

    response = client.get("/api/me")

    assert response.status_code == 401


@pytest.mark.parametrize("name,expected", [
    ("testviewer", 403),
    ("testlimited", 403),
    ("testadmin", 200)
])
def test_admin_endpoint_role_access(
    api_client, name, expected
):

    assert login(api_client, name).status_code == 200

    response = api_client["client"].get("/api/users")

    assert response.status_code == expected


def test_sensitive_identity_fields_not_exposed(api_client):

    response = login(api_client)

    assert response.status_code == 200

    forbidden = {
        "password",
        "digest",
        "salt",
        "token",
        "session"
    }

    assert forbidden.isdisjoint(response.json())

    me = api_client["client"].get("/api/me")

    assert me.status_code == 200
    assert forbidden.isdisjoint(me.json())


@pytest.mark.security
def test_login_sql_injection_rejected(api_client):

    response = login(
        api_client,
        name="' OR 1=1 --"
    )

    assert response.status_code == 401

    assert not api_client["client"].cookies.get("session")
