from backend.database.provider import sqlite3

import pytest

from contextlib import closing


pytestmark = pytest.mark.integration


def test_application_index(api_client):

    response = api_client["client"].get("/")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]


@pytest.mark.parametrize("endpoint", [
    "/api/me",
    "/api/records",
    "/api/users",
    "/api/audit/stats"
])
def test_anonymous_access_denied(api_client, endpoint):

    response = api_client["client"].get(endpoint)

    assert response.status_code == 401


def test_api_database_isolation(api_client, test_environment):

    database = api_client["database"]

    assert database.resolve() != (
        test_environment["data"] / "data.db"
    ).resolve()

    with closing(sqlite3.connect(database)) as connection:

        users = connection.execute(
            "SELECT name,role FROM users ORDER BY name"
        ).fetchall()

        assert users == [
            ("testadmin", "01"),
            ("testlimited", "03"),
            ("testviewer", "02")
        ]

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert not connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()
