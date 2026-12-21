
import pytest

from backend.authentication import auth as auth_module
from backend.authentication import users as users_module
from backend.database.db import db
from backend.database.provider import sqlite3
from backend.database.errors import classify_database_error

pytestmark = pytest.mark.security


@pytest.fixture
def contention_environment(api_client, monkeypatch):

    database = api_client["database"]

    def short_timeout_db():

        connection = db(database)

        connection.execute(
            "PRAGMA busy_timeout=100"
        )

        return connection

    monkeypatch.setattr(
        auth_module,
        "db",
        short_timeout_db
    )

    monkeypatch.setattr(
        users_module,
        "db",
        short_timeout_db
    )

    return api_client


def login(client, password):

    return client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": password
        }
    )


def snapshot(database):

    with db(database) as connection:

        users = [
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM users ORDER BY user_id"
            )
        ]

        audit_count = connection.execute(
            "SELECT COUNT(*) FROM audit_logs"
        ).fetchone()[0]

        return users, audit_count


def assert_contention_response(response):

    assert response.status_code == 503

    assert response.json() == {
        "detail": "Service temporarily unavailable"
    }

    assert response.headers["Retry-After"] == "1"

    assert response.headers["Cache-Control"] == "no-store"

    assert "database is locked" not in response.text


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"]
)
def test_real_sqlite_write_contention(
    contention_environment,
    journal_mode
):

    database = contention_environment["database"]

    with db(database) as owner:

        actual = owner.execute(
            "PRAGMA journal_mode=" + journal_mode
        ).fetchone()[0]

        assert actual.upper() == journal_mode

        owner.execute("BEGIN IMMEDIATE")

        try:

            with db(database) as contender:

                contender.execute(
                    "PRAGMA busy_timeout=100"
                )

                with pytest.raises(
                    sqlite3.OperationalError
                ) as captured:

                    contender.execute(
                        "BEGIN IMMEDIATE"
                    )

                information = classify_database_error(
                    captured.value
                )

                assert information.is_contention

                assert not contender.in_transaction

        finally:

            owner.rollback()

        assert not owner.in_transaction

    with db(database) as recovered:

        recovered.execute("BEGIN IMMEDIATE")

        assert recovered.in_transaction

        recovered.rollback()


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"]
)
def test_login_contention_and_recovery(
    contention_environment,
    journal_mode
):

    environment = contention_environment

    client = environment["client"]
    password = environment["password"]
    database = environment["database"]

    with db(database) as owner:

        actual = owner.execute(
            "PRAGMA journal_mode=" + journal_mode
        ).fetchone()[0]

        assert actual.upper() == journal_mode

        owner.execute("BEGIN IMMEDIATE")

        try:

            response = login(client, password)

            assert_contention_response(response)

            assert "session" not in response.cookies

        finally:

            owner.rollback()

    response = login(client, password)

    assert response.status_code == 200

    assert "session" in response.cookies

    assert client.get("/api/me").status_code == 200


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"]
)
def test_account_creation_contention_and_recovery(
    contention_environment,
    journal_mode
):

    environment = contention_environment

    client = environment["client"]
    database = environment["database"]

    response = login(
        client,
        environment["password"]
    )

    assert response.status_code == 200

    payload = {
        "name": "contention_probe_user",
        "password": "SyntheticPassword123!",
        "role": "02",
        "full_name": "Contention Probe",
        "department": "Test"
    }

    before = snapshot(database)

    with db(database) as owner:

        actual = owner.execute(
            "PRAGMA journal_mode=" + journal_mode
        ).fetchone()[0]

        assert actual.upper() == journal_mode

        owner.execute("BEGIN IMMEDIATE")

        try:

            response = client.post(
                "/api/users",
                json=payload
            )

            assert_contention_response(response)

        finally:

            owner.rollback()

    assert snapshot(database) == before

    response = client.post(
        "/api/users",
        json=payload
    )

    assert response.status_code == 200

    with db(database) as connection:

        count = connection.execute(
            "SELECT COUNT(*) FROM users WHERE name=?",
            (payload["name"],)
        ).fetchone()[0]

        assert count == 1


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"]
)
def test_read_access_during_reserved_write_lock(
    contention_environment,
    journal_mode
):

    environment = contention_environment

    client = environment["client"]
    database = environment["database"]

    assert login(
        client,
        environment["password"]
    ).status_code == 200

    with db(database) as owner:

        actual = owner.execute(
            "PRAGMA journal_mode=" + journal_mode
        ).fetchone()[0]

        assert actual.upper() == journal_mode

        owner.execute("BEGIN IMMEDIATE")

        try:

            assert client.get(
                "/api/me"
            ).status_code == 200

            assert client.get(
                "/api/users"
            ).status_code == 200

        finally:

            owner.rollback()


def test_real_exclusive_lock_rejects_read(
    contention_environment
):

    environment = contention_environment

    client = environment["client"]
    database = environment["database"]

    assert login(
        client,
        environment["password"]
    ).status_code == 200

    with db(database) as owner:

        actual = owner.execute(
            "PRAGMA journal_mode=DELETE"
        ).fetchone()[0]

        assert actual.upper() == "DELETE"

        owner.execute("BEGIN EXCLUSIVE")

        try:

            response = client.get("/api/me")

            assert_contention_response(response)

        finally:

            owner.rollback()

    assert client.get("/api/me").status_code == 200
