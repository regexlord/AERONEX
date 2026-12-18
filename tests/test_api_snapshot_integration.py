
import importlib
from backend.database.provider import sqlite3
import threading
from contextlib import contextmanager

import pytest

from fastapi import HTTPException
from backend.database.db import db
from backend.database.transactions import write_transaction

from test_api_documents import login, create_topic
from test_api_audit import seed_events


pytestmark = pytest.mark.integration


def install_snapshot_probe(monkeypatch, module_name):

    module = importlib.import_module(module_name)

    original_db = module.db
    original_read = module.read_transaction

    observations = []
    boundaries = []
    connections = []
    errors = []
    closures = []

    def observed_db():

        connection = original_db()

        connections.append(connection)

        owner_thread = threading.get_ident()
        original_close = connection.close

        def observed_close():

            current_thread = threading.get_ident()

            original_close()

            closure = {
                "connection": id(connection),
                "owner_thread": owner_thread,
                "closing_thread": current_thread,
                "verified_closed": False
            }

            try:

                assert current_thread == owner_thread

                try:

                    connection.execute("SELECT 1")

                except sqlite3.ProgrammingError as exc:

                    assert "closed" in str(exc).lower()

                    closure["verified_closed"] = True

                else:

                    raise AssertionError(
                        "Connection remained usable after close"
                    )

            except Exception as exc:

                errors.append(exc)

            finally:

                closures.append(closure)

        connection.close = observed_close

        inspecting = False

        def trace(statement):

            nonlocal inspecting

            sql = " ".join(
                statement.lower().split()
            )

            if inspecting:
                return

            if not sql.startswith("select"):
                return

            inspecting = True

            try:

                observations.append({
                    "sql": sql,
                    "connection": id(connection),
                    "transaction": connection.in_transaction,
                    "query_only": connection.execute(
                        "PRAGMA query_only"
                    ).fetchone()[0]
                })

            except Exception as exc:

                errors.append(exc)

            finally:

                inspecting = False

        connection.set_trace_callback(trace)

        return connection

    @contextmanager
    def observed_read(connection):

        boundaries.append((
            "before",
            connection.in_transaction,
            connection.execute(
                "PRAGMA query_only"
            ).fetchone()[0]
        ))

        try:

            with original_read(connection) as active:

                assert active is connection

                boundaries.append((
                    "inside",
                    connection.in_transaction,
                    connection.execute(
                        "PRAGMA query_only"
                    ).fetchone()[0]
                ))

                yield active

        finally:

            boundaries.append((
                "after",
                connection.in_transaction,
                connection.execute(
                    "PRAGMA query_only"
                ).fetchone()[0]
            ))

    monkeypatch.setattr(
        module,
        "db",
        observed_db
    )

    monkeypatch.setattr(
        module,
        "read_transaction",
        observed_read
    )

    return {
        "observations": observations,
        "boundaries": boundaries,
        "connections": connections,
        "errors": errors,
        "closures": closures
    }


def assert_snapshot(
    probe,
    expected_queries,
    *,
    schema_probes=False,
    permission_schema_probes=False
):

    assert not probe["errors"]

    assert probe["boundaries"] == [
        ("before", False, 0),
        ("inside", True, 1),
        ("after", False, 0)
    ]

    observations = probe["observations"]

    assert observations

    if schema_probes:
        schema_sql = (
            "select name from main.sqlite_master "
            "where type='table'"
        )

        assert len(observations) == len(expected_queries) + 2

        preflight = observations[0]
        confirmation = observations[2]

        assert preflight["sql"] == schema_sql
        assert preflight["transaction"] is False
        assert preflight["query_only"] == 0

        assert confirmation["sql"] == schema_sql
        assert confirmation["transaction"] is True
        assert confirmation["query_only"] == 1

        assert len({
            item["connection"] for item in observations
        }) == 1

        # Only the two explicitly verified schema queries
        # are separated from the original data contract.
        observations = (
            observations[1:2] + observations[3:]
        )

    if permission_schema_probes:
        assert not schema_probes

        schema_sql = (
            "select name from main.sqlite_master "
            "where type='table'"
        )

        assert len(observations) == len(expected_queries) + 4

        for index in (0, 1):
            observation = observations[index]
            assert observation["sql"] == schema_sql
            assert observation["transaction"] is False
            assert observation["query_only"] == 0

        for index in (3, 4):
            observation = observations[index]
            assert observation["sql"] == schema_sql
            assert observation["transaction"] is True
            assert observation["query_only"] == 1

        assert len({
            item["connection"] for item in observations
        }) == 1

        observations = [
            observations[2],
            observations[5],
            observations[6]
        ]

    assert len(observations) == len(expected_queries)

    for observation, expected in zip(
        observations,
        expected_queries
    ):

        assert expected in observation["sql"]

        if expected.startswith(
            "select user_id, name, role from users where user_id="
        ):
            assert "and digest!='!disabled'" in observation["sql"]

        assert observation["transaction"] is True

        assert observation["query_only"] == 1

    assert len({
        observation["connection"]
        for observation in observations
    }) == 1

    assert len(probe["connections"]) == 1


def assert_connections_closed(probe):

    assert probe["connections"]
    assert not probe["errors"]

    expected_connections = {
        id(connection)
        for connection in probe["connections"]
    }

    closures = probe["closures"]

    assert len(closures) == len(expected_connections)

    assert {
        closure["connection"]
        for closure in closures
    } == expected_connections

    for closure in closures:

        assert closure["owner_thread"] == (
            closure["closing_thread"]
        )

        assert closure["verified_closed"] is True


@pytest.mark.parametrize(
    "module_name,endpoint,expected_queries",
    [
        (
            "backend.authentication.users",
            "/api/users",
            [
                "select user_id, name, role from users where user_id=",
                "select name, role, full_name, department, "
                "digest != '!disabled' as active "
                "from users order by role, name"
            ]
        ),
        (
            "backend.documents.routes",
            "/api/records",
            [
                "select user_id, name, role from users where user_id=",
                "from records",
                "select user_id, name, role from users where user_id="
            ]
        ),
        (
            "backend.permissions.routes",
            "/api/permissions/testlimited",
            [
                "select user_id, name, role from users where user_id=",
                "from users",
                "from user_permissions"
            ]
        ),
        (
            "backend.audit.routes",
            "/api/audit/stats",
            [
                'select user_id, name, role from users where user_id=',
                "from audit_logs",
                "group by module",
                "group by result"
            ]
        ),
        (
            "backend.audit.routes",
            "/api/audit/logs",
            [
                'select user_id, name, role from users where user_id=',
                "select count(*) from audit_logs",
                "order by timestamp desc"
            ]
        )
    ]
)
def test_api_endpoint_uses_read_snapshot(
    api_client,
    monkeypatch,
    module_name,
    endpoint,
    expected_queries
):

    client = login(api_client)

    probe = install_snapshot_probe(
        monkeypatch,
        module_name
    )

    response = client.get(endpoint)

    assert response.status_code == 200

    assert_snapshot(
        probe,
        expected_queries,
        schema_probes=(module_name == "backend.documents.routes"),
        permission_schema_probes=(
            module_name == "backend.permissions.routes"
        )
    )

    assert_connections_closed(probe)


@pytest.mark.parametrize(
    "query,expected_codes",
    [
        ("", {"SNAP", "SNAP-01"}),
        ("Visible child", {"SNAP-01"}),
        ("Hidden branch", set())
    ]
)
def test_limited_records_share_permission_snapshot(
    api_client,
    monkeypatch,
    query,
    expected_codes
):

    client = login(api_client)

    create_topic(
        client,
        "SNAP",
        "Snapshot root"
    )

    create_topic(
        client,
        "SNAP-01",
        "Visible child"
    )

    create_topic(
        client,
        "SNAP-02",
        "Hidden branch"
    )

    response = client.post(
        "/api/permissions/grant",
        json={
            "username": "testlimited",
            "scope": "branch",
            "target": "SNAP-01"
        }
    )

    assert response.status_code == 200

    assert client.post(
        "/api/logout"
    ).status_code == 200

    client = login(
        api_client,
        "testlimited"
    )

    probe = install_snapshot_probe(
        monkeypatch,
        "backend.documents.routes"
    )

    response = client.get(
        "/api/records",
        params={"q": query}
    )

    assert response.status_code == 200

    assert {
        record["code"]
        for record in response.json()
    } == expected_codes

    assert_snapshot(
        probe,
        [
            "select user_id, name, role from users where user_id=",
            "from records",
            "select user_id, name, role from users where user_id=",
            "from user_permissions"
        ],
        schema_probes=True
    )

    assert_connections_closed(probe)


def test_audit_statistics_snapshot_consistency(
    api_client,
    monkeypatch
):

    client = login(api_client)

    seed_events(api_client)

    probe = install_snapshot_probe(
        monkeypatch,
        "backend.audit.routes"
    )

    response = client.get(
        "/api/audit/stats"
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] > 0

    assert result["total"] == sum(
        result["modules"].values()
    )

    assert result["total"] == sum(
        result["results"].values()
    )

    assert_snapshot(
        probe,
        [
            'select user_id, name, role from users where user_id=',
            "from audit_logs",
            "group by module",
            "group by result"
        ]
    )

    assert_connections_closed(probe)


@pytest.mark.parametrize(
    "page,limit",
    [(1, 2), (2, 3), (100, 5)]
)
def test_audit_pagination_snapshot_consistency(
    api_client,
    monkeypatch,
    page,
    limit
):

    client = login(api_client)

    seed_events(api_client)

    probe = install_snapshot_probe(
        monkeypatch,
        "backend.audit.routes"
    )

    response = client.get(
        "/api/audit/logs",
        params={
            "page": page,
            "limit": limit
        }
    )

    assert response.status_code == 200

    result = response.json()

    assert result["page"] == page
    assert result["limit"] == limit

    assert result["pages"] == (
        result["total"] + limit - 1
    ) // limit

    expected_count = min(
        limit,
        max(
            0,
            result["total"] - (page - 1) * limit
        )
    )

    assert len(result["items"]) == expected_count

    assert_snapshot(
        probe,
        [
            'select user_id, name, role from users where user_id=',
            "select count(*) from audit_logs",
            "order by timestamp desc"
        ]
    )

    assert_connections_closed(probe)


def test_api_snapshot_exception_cleanup(
    api_client,
    monkeypatch
):

    client = login(api_client)

    module = importlib.import_module(
        "backend.documents.routes"
    )

    probe = install_snapshot_probe(
        monkeypatch,
        "backend.documents.routes"
    )

    def fail_inside_snapshot(
        connection,
        user,
        records
    ):

        assert connection.in_transaction

        assert connection.execute(
            "PRAGMA query_only"
        ).fetchone()[0] == 1

        raise HTTPException(
            409,
            "Synthetic snapshot failure"
        )

    monkeypatch.setattr(
        module,
        "filter_records",
        fail_inside_snapshot
    )

    response = client.get("/api/records")

    assert response.status_code == 409

    assert response.json()["detail"] == (
        "Synthetic snapshot failure"
    )

    assert_snapshot(
        probe,
        [
            "select user_id, name, role from users where user_id=",
            "from records"
        ],
        schema_probes=True
    )

    assert_connections_closed(probe)

    with db(api_client["database"]) as connection:

        connection.execute("PRAGMA busy_timeout=0")

        with write_transaction(connection):

            connection.execute(
                "CREATE TABLE snapshot_recovery_probe(id INTEGER)"
            )

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert not connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()


@pytest.mark.parametrize(
    "username,endpoint",
    [
        ("testviewer", "/api/users"),
        ("testlimited", "/api/users"),
        ("testviewer", "/api/permissions/testlimited"),
        ("testlimited", "/api/audit/stats"),
        ("testviewer", "/api/audit/logs")
    ]
)
def test_denied_api_request_does_not_open_data_snapshot(
    api_client,
    monkeypatch,
    username,
    endpoint
):

    client = login(
        api_client,
        username
    )

    if endpoint == "/api/users":

        module_name = (
            "backend.authentication.users"
        )

    elif endpoint.startswith("/api/permissions/"):

        module_name = (
            "backend.permissions.routes"
        )

    else:

        module_name = (
            "backend.audit.routes"
        )

    probe = install_snapshot_probe(
        monkeypatch,
        module_name
    )

    response = client.get(endpoint)

    assert response.status_code == 403

    assert not probe["observations"]
    assert not probe["boundaries"]
    assert not probe["connections"]
    assert not probe["errors"]
    assert not probe["closures"]
