
import threading

from concurrent.futures import ThreadPoolExecutor

import pytest

from fastapi.testclient import TestClient

from backend.authentication import auth as auth_module
from backend.database.db import db

import main

pytestmark = pytest.mark.security

OLD_PASSWORD = "SyntheticOldPassword123!"
NEW_PASSWORD = "SyntheticNewPassword456!"

USERNAME = "credential_race_user"
RENAMED = "credential_race_renamed"


def login(client, name, password):

    return client.post(
        "/api/login",
        json={
            "name": name,
            "password": password
        }
    )


def set_journal_mode(database, journal_mode):

    with db(database) as connection:

        actual = connection.execute(
            "PRAGMA journal_mode=" + journal_mode
        ).fetchone()[0]

        assert actual.upper() == journal_mode


def account_state(database, user_id):

    with db(database) as connection:

        row = connection.execute(
            "SELECT user_id, name, role, salt, digest "
            "FROM users WHERE user_id=?",
            (user_id,)
        ).fetchone()

        assert row is not None

        return dict(row)


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"]
)
@pytest.mark.parametrize(
    "operation",
    ["reset", "rename", "deactivate"]
)
def test_credential_change_during_login(
    api_client,
    monkeypatch,
    journal_mode,
    operation
):

    database = api_client["database"]

    set_journal_mode(
        database,
        journal_mode
    )

    admin = api_client["client"]

    response = login(
        admin,
        "testadmin",
        api_client["password"]
    )

    assert response.status_code == 200

    response = admin.post(
        "/api/users",
        json={
            "name": USERNAME,
            "password": OLD_PASSWORD,
            "role": "02",
            "full_name": "Credential Race",
            "department": "Test"
        }
    )

    assert response.status_code == 200, response.text

    with db(database) as connection:

        user_id = connection.execute(
            "SELECT user_id FROM users WHERE name=?",
            (USERNAME,)
        ).fetchone()[0]

    before = account_state(
        database,
        user_id
    )

    existing_tokens = []

    for _ in range(2):

        with TestClient(main.app) as client:

            response = login(
                client,
                USERNAME,
                OLD_PASSWORD
            )

            assert response.status_code == 200

            existing_tokens.append(
                response.cookies["session"]
            )

    assert len(set(existing_tokens)) == 2

    credentials_checked = threading.Event()
    resume_login = threading.Event()

    original_digest = auth_module.digest

    def controlled_digest(password, salt):

        calculated = original_digest(
            password,
            salt
        )

        if (
            password == OLD_PASSWORD
            and salt == before["salt"]
            and not credentials_checked.is_set()
        ):

            credentials_checked.set()

            if not resume_login.wait(timeout=30):

                raise RuntimeError(
                    "Credential race synchronization timeout"
                )

        return calculated

    monkeypatch.setattr(
        auth_module,
        "digest",
        controlled_digest
    )

    def racing_login():

        with TestClient(main.app) as client:

            response = login(
                client,
                USERNAME,
                OLD_PASSWORD
            )

            return (
                response.status_code,
                "session" in response.cookies
            )

    with ThreadPoolExecutor(max_workers=1) as executor:

        future = executor.submit(racing_login)

        try:

            assert credentials_checked.wait(
                timeout=15
            ), "Login did not reach credential boundary"

            if operation == "reset":

                response = admin.post(
                    "/api/users/reset-password",
                    json={
                        "name": USERNAME,
                        "password": NEW_PASSWORD
                    }
                )

            elif operation == "rename":

                response = admin.post(
                    "/api/users/edit",
                    json={
                        "old_name": USERNAME,
                        "new_name": RENAMED
                    }
                )

            else:

                response = admin.post(
                    "/api/users/deactivate",
                    json={"name": USERNAME}
                )

            assert response.status_code == 200, (
                response.text
            )

            assert not future.done()

            for token in existing_tokens:

                assert auth_module.sessions.resolve(
                    token,
                    touch=False
                ) is None

        finally:

            resume_login.set()

        status, issued_cookie = future.result(
            timeout=30
        )

    assert status == 401
    assert not issued_cookie

    monkeypatch.setattr(
        auth_module,
        "digest",
        original_digest
    )

    after = account_state(
        database,
        user_id
    )

    assert after["user_id"] == before["user_id"]
    assert after["role"] == before["role"]

    for token in existing_tokens:

        with TestClient(main.app) as client:

            client.cookies.set(
                "session",
                token
            )

            assert client.get(
                "/api/me"
            ).status_code == 401

    with TestClient(main.app) as client:

        response = login(
            client,
            USERNAME,
            OLD_PASSWORD
        )

        assert response.status_code == 401

    if operation == "reset":

        assert after["salt"] != before["salt"]
        assert after["digest"] != before["digest"]
        assert after["name"] == USERNAME

        with TestClient(main.app) as client:

            response = login(
                client,
                USERNAME,
                NEW_PASSWORD
            )

            assert response.status_code == 200

            assert client.get(
                "/api/me"
            ).status_code == 200

    elif operation == "rename":

        assert after["name"] == RENAMED
        assert after["salt"] == before["salt"]
        assert after["digest"] == before["digest"]

        with TestClient(main.app) as client:

            response = login(
                client,
                RENAMED,
                OLD_PASSWORD
            )

            assert response.status_code == 200

            assert client.get(
                "/api/me"
            ).json()["name"] == RENAMED

    else:

        assert after["digest"] == "!disabled"

        with TestClient(main.app) as client:

            response = login(
                client,
                USERNAME,
                OLD_PASSWORD
            )

            assert response.status_code == 401

    assert admin.get("/api/me").status_code == 200

    with db(database) as connection:

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert not connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"]
)
def test_logout_cannot_resurrect_session(
    api_client,
    journal_mode
):

    database = api_client["database"]

    set_journal_mode(
        database,
        journal_mode
    )

    client = api_client["client"]

    response = login(
        client,
        "testadmin",
        api_client["password"]
    )

    assert response.status_code == 200

    token = response.cookies["session"]

    assert auth_module.sessions.resolve(
        token,
        touch=False
    ) is not None

    start = threading.Barrier(2)

    def resolve_repeatedly():

        start.wait(timeout=10)

        for _ in range(100):

            auth_module.sessions.resolve(
                token
            )

    def logout():

        with TestClient(main.app) as other:

            other.cookies.set(
                "session",
                token
            )

            start.wait(timeout=10)

            response = other.post(
                "/api/logout"
            )

            return response.status_code

    with ThreadPoolExecutor(max_workers=2) as executor:

        reader = executor.submit(
            resolve_repeatedly
        )

        writer = executor.submit(
            logout
        )

        assert writer.result(timeout=30) == 200

        reader.result(timeout=30)

    assert auth_module.sessions.resolve(
        token,
        touch=False
    ) is None

    for _ in range(10):

        assert auth_module.sessions.resolve(
            token
        ) is None

    with TestClient(main.app) as replay:

        replay.cookies.set(
            "session",
            token
        )

        assert replay.get(
            "/api/me"
        ).status_code == 401
