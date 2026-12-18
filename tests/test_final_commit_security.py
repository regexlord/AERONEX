
import threading

from concurrent.futures import ThreadPoolExecutor

import pytest

from fastapi.testclient import TestClient

from backend.authentication import auth as auth_module
from backend.authentication import users as users_module

from backend.database.db import db, ManagedConnection
from backend.database.provider import sqlite3

import main

pytestmark = pytest.mark.security

PASSWORD_A = "SyntheticPasswordAlpha123!"
PASSWORD_B = "SyntheticPasswordBeta456!"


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


def audit_count(database, action):

    with db(database) as connection:

        return connection.execute(
            "SELECT COUNT(*) FROM audit_logs "
            "WHERE action=?",
            (action,)
        ).fetchone()[0]


def assert_integrity(database):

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
def test_login_commit_failure_revokes_session(
    api_client,
    monkeypatch,
    journal_mode
):

    database = api_client["database"]

    set_journal_mode(database, journal_mode)

    client = api_client["client"]

    before = audit_count(database, "LOGIN")

    captured = []
    failures = []

    manager_class = type(auth_module.sessions)

    original_create = manager_class.create
    original_commit = ManagedConnection.commit

    def capture_create(self, *args, **kwargs):

        token = original_create(
            self, *args, **kwargs
        )

        captured.append(token)

        return token

    def failing_commit(connection):

        if connection.in_transaction and captured:

            failures.append(True)

            raise sqlite3.OperationalError(
                "database is locked"
            )

        return original_commit(connection)

    with monkeypatch.context() as patch:

        patch.setattr(
            manager_class,
            "create",
            capture_create
        )

        patch.setattr(
            ManagedConnection,
            "commit",
            failing_commit
        )

        response = login(
            client,
            "testviewer",
            api_client["password"]
        )

        assert response.status_code == 503

        assert response.headers.get(
            "Retry-After"
        ) == "1"

        assert "session" not in response.cookies

    assert len(captured) == 1
    assert len(failures) == 1

    assert auth_module.sessions.resolve(
        captured[0], touch=False
    ) is None

    assert audit_count(
        database, "LOGIN"
    ) == before

    with TestClient(main.app) as replay:

        replay.cookies.set(
            "session", captured[0]
        )

        assert replay.get(
            "/api/me"
        ).status_code == 401

    response = login(
        client,
        "testviewer",
        api_client["password"]
    )

    assert response.status_code == 200

    assert client.get(
        "/api/me"
    ).status_code == 200

    assert audit_count(
        database, "LOGIN"
    ) == before + 1

    assert_integrity(database)


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"]
)
@pytest.mark.parametrize(
    "first_password,second_password",
    [
        (PASSWORD_A, PASSWORD_B),
        (PASSWORD_B, PASSWORD_A)
    ]
)
def test_concurrent_password_reset_commit_order(
    api_client,
    monkeypatch,
    journal_mode,
    first_password,
    second_password
):

    database = api_client["database"]

    set_journal_mode(database, journal_mode)

    admin = api_client["client"]

    response = login(
        admin,
        "testadmin",
        api_client["password"]
    )

    assert response.status_code == 200

    admin_token = response.cookies["session"]

    with TestClient(main.app) as viewer:

        response = login(
            viewer,
            "testviewer",
            api_client["password"]
        )

        assert response.status_code == 200

        old_token = response.cookies["session"]

    with db(database) as connection:

        identity = connection.execute(
            "SELECT user_id FROM users WHERE name=?",
            ("testviewer",)
        ).fetchone()[0]

    before = audit_count(
        database, "PASSWORD_RESET"
    )

    first_prepared = threading.Event()
    second_prepared = threading.Event()
    first_committed = threading.Event()
    release_first = threading.Event()

    original_prepare = (
        users_module.prepare_new_credentials
    )

    def controlled_prepare(password):

        credentials = original_prepare(password)

        if password == first_password:

            first_prepared.set()

            if not release_first.wait(20):

                raise RuntimeError(
                    "First reset synchronization timeout"
                )

        elif password == second_password:

            second_prepared.set()

            if not first_committed.wait(20):

                raise RuntimeError(
                    "Second reset synchronization timeout"
                )

        return credentials

    monkeypatch.setattr(
        users_module,
        "prepare_new_credentials",
        controlled_prepare
    )

    def reset(password):

        with TestClient(main.app) as client:

            client.cookies.set(
                "session", admin_token
            )

            return client.post(
                "/api/users/reset-password",
                json={
                    "name": "testviewer",
                    "password": password
                }
            ).status_code

    with ThreadPoolExecutor(
        max_workers=2
    ) as executor:

        first = executor.submit(
            reset, first_password
        )

        try:

            assert first_prepared.wait(10)

            second = executor.submit(
                reset, second_password
            )

            assert second_prepared.wait(10)

            release_first.set()

            assert first.result(timeout=20) == 200

            assert not second.done()

            first_committed.set()

            assert second.result(timeout=20) == 200

        finally:

            release_first.set()
            first_committed.set()

    assert audit_count(
        database, "PASSWORD_RESET"
    ) == before + 2

    assert auth_module.sessions.resolve(
        old_token, touch=False
    ) is None

    assert auth_module.sessions.resolve(
        admin_token, touch=False
    ) is not None

    with db(database) as connection:

        row = connection.execute(
            "SELECT user_id, salt, digest FROM users "
            "WHERE name=?",
            ("testviewer",)
        ).fetchone()

        assert row["user_id"] == identity

        assert row["digest"] == auth_module.digest(
            second_password,
            row["salt"]
        )

    with TestClient(main.app) as viewer:

        assert login(
            viewer,
            "testviewer",
            first_password
        ).status_code == 401

        assert login(
            viewer,
            "testviewer",
            api_client["password"]
        ).status_code == 401

        assert login(
            viewer,
            "testviewer",
            second_password
        ).status_code == 200

        assert viewer.get(
            "/api/me"
        ).status_code == 200

    assert_integrity(database)
