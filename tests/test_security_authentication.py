import hashlib
import re
from backend.database.provider import sqlite3

from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from backend.authentication.auth import digest


pytestmark = [
    pytest.mark.integration,
    pytest.mark.security
]


def sign_in(client, environment, name="testadmin"):
    return client.post(
        "/api/login",
        json={
            "name": name,
            "password": environment["password"]
        }
    )


def test_password_digest_algorithm():
    password = "Synthetic-Test-Password"
    salt = "0123456789abcdef0123456789abcdef"

    expected = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        bytes.fromhex(salt),
        600000
    ).hex()

    assert digest(password, salt) == expected
    assert len(expected) == 64
    assert expected != password


def test_password_digest_salt_isolation():
    password = "Synthetic-Test-Password"

    first = digest(password, "01" * 16)
    second = digest(password, "02" * 16)

    assert first != second


def test_password_digest_password_isolation():
    salt = "01" * 16

    assert digest("Password-A", salt) != digest(
        "Password-B", salt
    )


def test_stored_password_security(api_client):
    with closing(sqlite3.connect(
        api_client["database"]
    )) as connection:

        connection.row_factory = sqlite3.Row

        users = connection.execute(
            "SELECT name,salt,digest FROM users "
            "WHERE name IN (?,?,?)",
            ("testadmin", "testviewer", "testlimited")
        ).fetchall()

    assert len(users) == 3

    salts = set()
    digests = set()

    for user in users:
        assert re.fullmatch(
            r"[0-9a-f]{32}", user["salt"]
        )

        assert re.fullmatch(
            r"[0-9a-f]{64}", user["digest"]
        )

        assert user["digest"] != api_client["password"]

        assert digest(
            api_client["password"],
            user["salt"]
        ) == user["digest"]

        salts.add(user["salt"])
        digests.add(user["digest"])

    assert len(salts) == 3
    assert len(digests) == 3


def test_session_token_uniqueness(api_client):
    client = api_client["client"]

    tokens = set()

    for _ in range(4):
        response = sign_in(client, api_client)

        assert response.status_code == 200

        token = client.cookies.get("session")

        assert token
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)
        assert token not in tokens

        tokens.add(token)

    assert len(tokens) == 4


def test_client_identity_isolation(api_client):
    from main import app

    admin = api_client["client"]

    assert sign_in(admin, api_client).status_code == 200

    with TestClient(app) as viewer:

        assert sign_in(
            viewer, api_client, "testviewer"
        ).status_code == 200

        assert admin.cookies.get("session") != (
            viewer.cookies.get("session")
        )

        assert admin.get("/api/me").json()["role"] == "01"
        assert viewer.get("/api/me").json()["role"] == "02"

        assert admin.get("/api/users").status_code == 200
        assert viewer.get("/api/users").status_code == 403


def test_logout_isolated_between_users(api_client):
    from main import app

    admin = api_client["client"]

    assert sign_in(admin, api_client).status_code == 200

    with TestClient(app) as viewer:

        assert sign_in(
            viewer, api_client, "testviewer"
        ).status_code == 200

        assert viewer.post("/api/logout").status_code == 200

        assert viewer.get("/api/me").status_code == 401
        assert admin.get("/api/me").status_code == 200


def test_anonymous_client_isolation(api_client):
    from main import app

    admin = api_client["client"]

    assert sign_in(admin, api_client).status_code == 200

    with TestClient(app) as anonymous:

        assert anonymous.get("/api/me").status_code == 401
        assert anonymous.get("/api/users").status_code == 401

        assert admin.get("/api/me").status_code == 200


def test_disabled_account_invalidates_existing_session(api_client):
    client = api_client["client"]

    assert sign_in(
        client, api_client, "testviewer"
    ).status_code == 200

    assert client.get("/api/me").status_code == 200

    with closing(sqlite3.connect(
        api_client["database"]
    )) as connection:

        connection.execute(
            "UPDATE users SET digest=? WHERE name=?",
            ("!disabled", "testviewer")
        )

        connection.commit()

    assert client.get("/api/me").status_code == 401


def test_failed_login_does_not_issue_token(api_client):
    client = api_client["client"]

    response = client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": "incorrect-synthetic-password"
        }
    )

    assert response.status_code == 401
    assert "set-cookie" not in response.headers
    assert not client.cookies.get("session")


def test_failed_login_responses_are_consistent(api_client):
    client = api_client["client"]

    responses = []

    for name in ("testadmin", "nonexistent-test-user"):

        response = client.post(
            "/api/login",
            json={
                "name": name,
                "password": "incorrect-synthetic-password"
            }
        )

        assert response.status_code == 401
        responses.append(response.json())

    assert responses[0] == responses[1]
