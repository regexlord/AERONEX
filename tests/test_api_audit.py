import json
from backend.database.provider import sqlite3
import uuid

from contextlib import closing
from datetime import datetime, timezone, timedelta

import pytest

from backend.audit.logger import log_event

from test_api_documents import (
    login,
    create_topic,
    get_records,
    upload
)

pytestmark = pytest.mark.integration


def logs(client, **params):
    response = client.get(
        "/api/audit/logs",
        params=params
    )

    assert response.status_code == 200
    return response.json()


def stats(client):
    response = client.get("/api/audit/stats")

    assert response.status_code == 200
    return response.json()


def seed_events(api_client):
    events = [
        ("authentication", "TEST_LOGIN", "success"),
        ("authentication", "TEST_LOGIN_FAILED", "failed"),
        ("users", "TEST_USER_CREATED", "success"),
        ("permissions", "TEST_PERMISSION_GRANTED", "success"),
        ("documents", "TEST_FILE_ACCESSED", "success"),
        ("documents", "TEST_FILE_DENIED", "denied")
    ]

    identifiers = []

    with closing(sqlite3.connect(
        api_client["database"]
    )) as connection:

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")

        for index, (module, action, result) in enumerate(events):

            event_id = log_event(
                connection,
                actor={
                    "name": "testviewer",
                    "role": "02"
                },
                module=module,
                action=action,
                result=result,
                target_type="record",
                target_id=str(index + 100),
                details="Synthetic audit marker",
                new_value={
                    "title": "Audit test record",
                    "password": "SECRET_PASSWORD_MARKER",
                    "salt": "SECRET_SALT_MARKER",
                    "digest": "SECRET_DIGEST_MARKER",
                    "token": "SECRET_TOKEN_MARKER"
                }
            )

            identifiers.append(event_id)

        connection.commit()

    return identifiers


@pytest.fixture
def environment(api_client):
    client = login(api_client)

    identifiers = seed_events(api_client)

    return {
        "client": client,
        "api_client": api_client,
        "identifiers": identifiers
    }


def test_audit_statistics_structure(environment):
    result = stats(environment["client"])

    assert set(result) == {
        "total", "modules", "results"
    }

    assert isinstance(result["total"], int)
    assert isinstance(result["modules"], dict)
    assert isinstance(result["results"], dict)


def test_audit_statistics_consistency(environment):
    result = stats(environment["client"])

    assert result["total"] >= 6

    assert sum(
        result["modules"].values()
    ) == result["total"]

    assert sum(
        result["results"].values()
    ) == result["total"]


def test_audit_statistics_modules(environment):
    result = stats(environment["client"])

    assert {
        "authentication",
        "users",
        "permissions",
        "documents"
    }.issubset(result["modules"])


def test_audit_statistics_results(environment):
    result = stats(environment["client"])

    assert {
        "success", "failed", "denied"
    }.issubset(result["results"])


def test_audit_log_structure(environment):
    result = logs(environment["client"])

    assert set(result) == {
        "items",
        "total",
        "page",
        "limit",
        "pages"
    }

    assert result["page"] == 1
    assert result["limit"] == 50
    assert result["total"] >= 6

    assert result["pages"] == (
        result["total"] + 49
    ) // 50


def test_audit_event_fields(environment):
    result = logs(
        environment["client"],
        q="Synthetic audit marker"
    )

    expected = {
        "event_id",
        "timestamp",
        "user_id",
        "username",
        "role",
        "module",
        "action",
        "target_type",
        "target_id",
        "old_value",
        "new_value",
        "result",
        "details"
    }

    assert len(result["items"]) == 6

    for item in result["items"]:
        assert set(item) == expected


def test_audit_event_uuid(environment):
    result = logs(
        environment["client"],
        q="Synthetic audit marker"
    )

    identifiers = [
        item["event_id"]
        for item in result["items"]
    ]

    assert set(identifiers) == set(
        environment["identifiers"]
    )

    assert len(identifiers) == len(set(identifiers))

    for identifier in identifiers:
        assert uuid.UUID(identifier).version == 4


def test_audit_utc_timestamp(environment):
    result = logs(
        environment["client"],
        q="Synthetic audit marker"
    )

    for item in result["items"]:

        timestamp = item["timestamp"]

        assert timestamp.endswith("Z")

        parsed = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        assert parsed.utcoffset() == timedelta(0)


def test_audit_actor_identity(environment):
    result = logs(
        environment["client"],
        q="Synthetic audit marker"
    )

    with closing(sqlite3.connect(
        environment["api_client"]["database"]
    )) as connection:

        expected_user_id = connection.execute(
            "SELECT user_id FROM users WHERE name=?",
            ("testviewer",)
        ).fetchone()[0]

    for item in result["items"]:

        assert item["username"] == "testviewer"
        assert item["role"] == "02"
        assert item["user_id"] == expected_user_id


@pytest.mark.parametrize("module,expected", [
    ("authentication", 2),
    ("users", 1),
    ("permissions", 1),
    ("documents", 2)
])
def test_module_filter(environment, module, expected):
    result = logs(
        environment["client"],
        module=module,
        q="Synthetic audit marker"
    )

    assert result["total"] == expected

    assert all(
        item["module"] == module
        for item in result["items"]
    )


@pytest.mark.parametrize("status,expected", [
    ("success", 4),
    ("failed", 1),
    ("denied", 1)
])
def test_result_filter(environment, status, expected):
    result = logs(
        environment["client"],
        result=status,
        q="Synthetic audit marker"
    )

    assert result["total"] == expected

    assert all(
        item["result"] == status
        for item in result["items"]
    )


@pytest.mark.parametrize("username", [
    "testviewer",
    "TESTVIEWER",
    " testviewer "
])
def test_username_filter(environment, username):
    result = logs(
        environment["client"],
        username=username,
        q="Synthetic audit marker"
    )

    assert result["total"] == 6

    assert all(
        item["username"] == "testviewer"
        for item in result["items"]
    )


@pytest.mark.parametrize("query", [
    "TEST_FILE_DENIED",
    "test_file_denied",
    " TEST_FILE_DENIED "
])
def test_action_search(environment, query):
    result = logs(
        environment["client"],
        q=query
    )

    assert result["total"] == 1
    assert result["items"][0]["action"] == (
        "TEST_FILE_DENIED"
    )


def test_details_search(environment):
    result = logs(
        environment["client"],
        q="Synthetic audit marker"
    )

    assert result["total"] == 6


def test_target_id_search(environment):
    result = logs(
        environment["client"],
        q="105",
        module="documents",
        result="denied",
        username="testviewer"
    )

    assert result["total"] == 1
    assert result["items"][0]["target_id"] == "105"


def test_event_id_search(environment):
    identifier = environment["identifiers"][0]

    result = logs(
        environment["client"],
        q=identifier
    )

    assert result["total"] == 1
    assert result["items"][0]["event_id"] == identifier


def test_snapshot_search(environment):
    result = logs(
        environment["client"],
        q="Audit test record"
    )

    assert result["total"] == 6


def test_combined_filters(environment):
    result = logs(
        environment["client"],
        module="documents",
        result="denied",
        username="TESTVIEWER",
        q="Synthetic audit marker"
    )

    assert result["total"] == 1
    assert result["items"][0]["action"] == (
        "TEST_FILE_DENIED"
    )


def test_no_matching_events(environment):
    result = logs(
        environment["client"],
        q="NONEXISTENT_AUDIT_MARKER"
    )

    assert result["items"] == []
    assert result["total"] == 0
    assert result["pages"] == 0


def test_pagination(environment):
    client = environment["client"]

    collected = []

    for page in range(1, 4):

        result = logs(
            client,
            q="Synthetic audit marker",
            page=page,
            limit=2
        )

        assert result["total"] == 6
        assert result["pages"] == 3
        assert result["page"] == page
        assert result["limit"] == 2
        assert len(result["items"]) == 2

        collected.extend(
            item["event_id"]
            for item in result["items"]
        )

    assert len(collected) == 6
    assert len(set(collected)) == 6

    assert set(collected) == set(
        environment["identifiers"]
    )


def test_page_beyond_results(environment):
    result = logs(
        environment["client"],
        q="Synthetic audit marker",
        page=4,
        limit=2
    )

    assert result["total"] == 6
    assert result["pages"] == 3
    assert result["items"] == []


def test_reverse_chronological_order(environment):
    result = logs(
        environment["client"],
        q="Synthetic audit marker"
    )

    timestamps = [
        item["timestamp"]
        for item in result["items"]
    ]

    assert timestamps == sorted(
        timestamps, reverse=True
    )


def test_date_range_inclusive(environment):
    client = environment["client"]

    baseline = logs(
        client,
        q="Synthetic audit marker"
    )

    dates = [
        item["timestamp"][:10]
        for item in baseline["items"]
    ]

    result = logs(
        client,
        q="Synthetic audit marker",
        date_from=min(dates),
        date_to=max(dates)
    )

    assert result["total"] == 6


def test_future_date_excludes_events(environment):
    future = (
        datetime.now(timezone.utc).date()
        + timedelta(days=2)
    ).isoformat()

    result = logs(
        environment["client"],
        q="Synthetic audit marker",
        date_from=future
    )

    assert result["total"] == 0


@pytest.mark.parametrize("params,status", [
    ({"module": "invalid"}, 400),
    ({"result": "invalid"}, 400),
    ({"date_from": "2026-12-31",
      "date_to": "2026-01-01"}, 400),
    ({"date_to": "9999-12-31"}, 400),
    ({"date_from": "invalid"}, 422),
    ({"date_to": "invalid"}, 422),
    ({"page": 0}, 422),
    ({"page": -1}, 422),
    ({"page": 1000001}, 422),
    ({"page": "invalid"}, 422),
    ({"limit": 0}, 422),
    ({"limit": 201}, 422),
    ({"limit": "invalid"}, 422),
    ({"q": "x" * 201}, 422),
    ({"username": "x" * 101}, 422)
])
def test_invalid_query_parameters(
    api_client, params, status
):
    client = login(api_client)

    response = client.get(
        "/api/audit/logs",
        params=params
    )

    assert response.status_code == status


@pytest.mark.security
@pytest.mark.parametrize("endpoint", [
    "/api/audit/stats",
    "/api/audit/logs"
])
def test_anonymous_access_denied(api_client, endpoint):
    response = api_client["client"].get(endpoint)

    assert response.status_code == 401


@pytest.mark.security
@pytest.mark.parametrize("username", [
    "testviewer",
    "testlimited"
])
@pytest.mark.parametrize("endpoint", [
    "/api/audit/stats",
    "/api/audit/logs"
])
def test_non_admin_access_denied(
    api_client, username, endpoint
):
    client = login(api_client, username)

    response = client.get(endpoint)

    assert response.status_code == 403


@pytest.mark.security
def test_snapshot_sensitive_fields_removed(environment):
    result = logs(
        environment["client"],
        q="Synthetic audit marker"
    )

    for item in result["items"]:

        snapshot = json.loads(item["new_value"])

        assert snapshot == {
            "title": "Audit test record"
        }

        for field in (
            "password", "salt", "digest", "token"
        ):
            assert field not in snapshot


@pytest.mark.security
def test_sensitive_values_not_returned(environment):
    response = environment["client"].get(
        "/api/audit/logs",
        params={"q": "Synthetic audit marker"}
    )

    assert response.status_code == 200

    for marker in (
        "SECRET_PASSWORD_MARKER",
        "SECRET_SALT_MARKER",
        "SECRET_DIGEST_MARKER",
        "SECRET_TOKEN_MARKER"
    ):
        assert marker not in response.text


@pytest.mark.security
@pytest.mark.parametrize("params", [
    {"q": "' OR 1=1 --"},
    {"username": "' OR 1=1 --"},
    {"q": "%"},
    {"q": "_NONEXISTENT_"}
])
def test_search_is_literal(environment, params):
    result = logs(
        environment["client"],
        **params
    )

    assert result["total"] == 0
    assert result["items"] == []


def test_real_login_audit_event(api_client):
    client = login(api_client)

    result = logs(
        client,
        module="authentication",
        username="testadmin"
    )

    assert any(
        item["action"] == "LOGIN"
        and item["result"] == "success"
        for item in result["items"]
    )


def test_real_document_access_audit_event(api_client):
    client = login(api_client)

    create_topic(client)

    assert upload(client).status_code == 200

    document = next(
        item for item in get_records(client)
        if item["kind"] == "document"
    )

    response = client.get(
        "/api/file/" + str(document["id"])
    )

    assert response.status_code == 200

    result = logs(
        client,
        module="documents",
        q="FILE_ACCESSED"
    )

    assert any(
        item["action"] == "FILE_ACCESSED"
        and item["target_id"] == str(document["id"])
        and item["result"] == "success"
        for item in result["items"]
    )
