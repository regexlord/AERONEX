from backend.database.provider import sqlite3
from contextlib import closing

import pytest

from test_api_documents import (
    login,
    payload,
    create_topic,
    get_records,
    upload,
    FILE_CONTENT
)

pytestmark = pytest.mark.integration

USERNAME = "testlimited"


def switch_user(api_client, username):
    client = api_client["client"]

    assert client.post(
        "/api/logout"
    ).status_code == 200

    return login(api_client, username)


def grant(
    client,
    scope,
    target,
    username=USERNAME
):
    return client.post(
        "/api/permissions/grant",
        json={
            "username": username,
            "scope": scope,
            "target": str(target)
        }
    )


def permissions(client, username=USERNAME):
    response = client.get(
        "/api/permissions/" + username
    )

    assert response.status_code == 200
    return response.json()


def revoke(client, permission_id):
    return client.delete(
        "/api/permissions/" + str(permission_id)
    )


def download(client, record_id):
    return client.get(
        "/api/file/" + str(record_id)
    )


def audit_count(api_client, action):
    with closing(sqlite3.connect(
        api_client["database"]
    )) as connection:

        return connection.execute(
            "SELECT COUNT(*) FROM audit_logs "
            "WHERE module=? AND action=?",
            ("permissions", action)
        ).fetchone()[0]


@pytest.fixture
def environment(api_client):
    client = login(api_client)

    create_topic(client, "TEST", "Aircraft")
    create_topic(client, "TEST-01", "Electrical")
    create_topic(client, "TEST-01-01", "Generator")
    create_topic(client, "TEST-010", "Other branch")
    create_topic(client, "TEST-02", "Hydraulic")

    documents = {}

    for code in (
        "TEST-01",
        "TEST-01-01",
        "TEST-010",
        "TEST-02"
    ):
        response = upload(
            client,
            code=code,
            filename=code + ".txt"
        )

        assert response.status_code == 200

    response = client.post(
        "/api/records",
        json=payload(
            "TEST-02",
            "Hydraulic catalog",
            "catalog"
        )
    )

    assert response.status_code == 200

    records = get_records(client)

    for record in records:
        if record["kind"] == "document":
            documents[record["code"]] = record["id"]

    assert len(documents) == 4

    return {
        "client": client,
        "documents": documents,
        "records": records,
        "api_client": api_client
    }


def test_empty_permissions(api_client):
    client = login(api_client)

    assert permissions(client) == []


def test_grant_category(api_client):
    client = login(api_client)

    response = grant(client, "category", "document")

    assert response.status_code == 200
    assert response.json()["success"] is True

    rows = permissions(client)

    assert len(rows) == 1
    assert rows[0]["scope"] == "category"
    assert rows[0]["target"] == "document"


@pytest.mark.parametrize("category", [
    "document",
    "catalog",
    "image",
    "aircraft",
    "component",
    "topic"
])
def test_valid_categories(api_client, category):
    client = login(api_client)

    assert grant(
        client, "category", category
    ).status_code == 200

    assert permissions(client)[0]["target"] == category


def test_category_normalization(api_client):
    client = login(api_client)

    assert grant(
        client, "category", " DOCUMENT "
    ).status_code == 200

    assert permissions(client)[0]["target"] == "document"


def test_grant_branch(environment):
    client = environment["client"]

    assert grant(
        client, "branch", "TEST-01"
    ).status_code == 200

    rows = permissions(client)

    assert len(rows) == 1
    assert rows[0]["scope"] == "branch"
    assert rows[0]["target"] == "TEST-01"


def test_branch_normalization(environment):
    client = environment["client"]

    assert grant(
        client, "branch", " test-01 "
    ).status_code == 200

    assert permissions(client)[0]["target"] == "TEST-01"


def test_grant_record(environment):
    client = environment["client"]
    record_id = environment["documents"]["TEST-01"]

    assert grant(
        client, "record", record_id
    ).status_code == 200

    rows = permissions(client)

    assert len(rows) == 1
    assert rows[0]["scope"] == "record"
    assert rows[0]["target"] == str(record_id)


def test_record_id_normalization(environment):
    client = environment["client"]
    record_id = environment["documents"]["TEST-01"]

    assert grant(
        client, "record", "000" + str(record_id)
    ).status_code == 200

    assert permissions(client)[0]["target"] == str(record_id)


def test_duplicate_grant(api_client):
    client = login(api_client)

    for _ in range(2):
        assert grant(
            client, "category", "document"
        ).status_code == 200

    assert len(permissions(client)) == 1

    assert audit_count(
        api_client, "PERMISSION_GRANTED"
    ) == 1


@pytest.mark.parametrize(
    "scope,target,status",
    [
        ("invalid", "document", 400),
        ("category", "invalid", 400),
        ("category", "", 400),
        ("branch", "TEST--01", 400),
        ("branch", "MISSING", 404),
        ("record", "abc", 400),
        ("record", "-1", 400),
        ("record", "1.5", 400),
        ("record", "999999", 404)
    ]
)
def test_invalid_permission(
    api_client, scope, target, status
):
    client = login(api_client)

    response = grant(client, scope, target)

    assert response.status_code == status
    assert permissions(client) == []

    assert audit_count(
        api_client, "PERMISSION_GRANTED"
    ) == 0


@pytest.mark.parametrize(
    "username,status",
    [
        ("testadmin", 400),
        ("testviewer", 400),
        ("missinguser", 404)
    ]
)
def test_invalid_permission_user(
    api_client, username, status
):
    client = login(api_client)

    assert grant(
        client,
        "category",
        "document",
        username
    ).status_code == status

    assert permissions(client) == []


@pytest.mark.parametrize(
    "username,status",
    [
        ("testadmin", 400),
        ("testviewer", 400),
        ("missinguser", 404)
    ]
)
def test_invalid_permission_listing(
    api_client, username, status
):
    client = login(api_client)

    response = client.get(
        "/api/permissions/" + username
    )

    assert response.status_code == status


def test_revoke_permission(api_client):
    client = login(api_client)

    assert grant(
        client, "category", "document"
    ).status_code == 200

    permission_id = permissions(client)[0]["id"]

    response = revoke(client, permission_id)

    assert response.status_code == 200
    assert response.json()["success"] is True
    assert permissions(client) == []


def test_revoke_missing_permission(api_client):
    client = login(api_client)

    assert revoke(
        client, 999999
    ).status_code == 404


def test_category_access(environment):
    client = environment["client"]
    documents = environment["documents"]

    assert grant(
        client, "category", "document"
    ).status_code == 200

    client = switch_user(
        environment["api_client"], USERNAME
    )

    records = get_records(client)

    visible = {
        row["id"] for row in records
        if row["kind"] != "topic"
    }

    assert visible == set(documents.values())

    for record_id in documents.values():
        response = download(client, record_id)

        assert response.status_code == 200
        assert response.content == FILE_CONTENT


def test_branch_access(environment):
    client = environment["client"]
    documents = environment["documents"]

    assert grant(
        client, "branch", "TEST-01"
    ).status_code == 200

    client = switch_user(
        environment["api_client"], USERNAME
    )

    visible = {
        row["id"] for row in get_records(client)
        if row["kind"] == "document"
    }

    assert visible == {
        documents["TEST-01"],
        documents["TEST-01-01"]
    }

    assert download(
        client, documents["TEST-01"]
    ).status_code == 200

    assert download(
        client, documents["TEST-01-01"]
    ).status_code == 200

    assert download(
        client, documents["TEST-02"]
    ).status_code == 404


@pytest.mark.security
def test_branch_boundary(environment):
    client = environment["client"]
    documents = environment["documents"]

    assert grant(
        client, "branch", "TEST-01"
    ).status_code == 200

    client = switch_user(
        environment["api_client"], USERNAME
    )

    assert documents["TEST-010"] not in {
        row["id"] for row in get_records(client)
    }

    assert download(
        client, documents["TEST-010"]
    ).status_code == 404


def test_single_record_access(environment):
    client = environment["client"]
    documents = environment["documents"]

    selected = documents["TEST-01-01"]

    assert grant(
        client, "record", selected
    ).status_code == 200

    client = switch_user(
        environment["api_client"], USERNAME
    )

    visible = {
        row["id"] for row in get_records(client)
        if row["kind"] != "topic"
    }

    assert visible == {selected}

    for record_id in documents.values():
        response = download(client, record_id)

        expected = 200 if record_id == selected else 404

        assert response.status_code == expected


def test_ancestor_navigation(environment):
    client = environment["client"]

    selected = environment["documents"]["TEST-01-01"]

    assert grant(
        client, "record", selected
    ).status_code == 200

    client = switch_user(
        environment["api_client"], USERNAME
    )

    records = get_records(client)

    topics = {
        row["code"] for row in records
        if row["kind"] == "topic"
    }

    assert topics == {
        "TEST",
        "TEST-01",
        "TEST-01-01"
    }

    assert {
        row["id"] for row in records
        if row["kind"] != "topic"
    } == {selected}


def test_combined_permissions(environment):
    client = environment["client"]
    documents = environment["documents"]

    assert grant(
        client, "branch", "TEST-01"
    ).status_code == 200

    assert grant(
        client, "record", documents["TEST-02"]
    ).status_code == 200

    client = switch_user(
        environment["api_client"], USERNAME
    )

    visible = {
        row["id"] for row in get_records(client)
        if row["kind"] == "document"
    }

    assert visible == {
        documents["TEST-01"],
        documents["TEST-01-01"],
        documents["TEST-02"]
    }


@pytest.mark.security
def test_search_does_not_bypass_permissions(environment):
    client = environment["client"]
    documents = environment["documents"]

    assert grant(
        client, "record", documents["TEST-01"]
    ).status_code == 200

    client = switch_user(
        environment["api_client"], USERNAME
    )

    records = get_records(client, "TEST-02")

    assert documents["TEST-02"] not in {
        row["id"] for row in records
    }


@pytest.mark.security
def test_immediate_revocation(environment):
    from fastapi.testclient import TestClient

    admin = environment["client"]
    api_client = environment["api_client"]

    record_id = environment["documents"]["TEST-01"]

    assert grant(
        admin, "record", record_id
    ).status_code == 200

    permission_id = permissions(admin)[0]["id"]

    with TestClient(admin.app) as limited:

        response = limited.post(
            "/api/login",
            json={
                "name": USERNAME,
                "password": api_client["password"]
            }
        )

        assert response.status_code == 200

        assert download(
            limited, record_id
        ).status_code == 200

        assert revoke(
            admin, permission_id
        ).status_code == 200

        assert get_records(limited) == []

        response = download(limited, record_id)

        assert response.status_code == 404
        assert FILE_CONTENT not in response.content


@pytest.mark.security
@pytest.mark.parametrize("username", [
    "testviewer",
    "testlimited"
])
@pytest.mark.parametrize("operation", [
    "list",
    "grant",
    "revoke"
])
def test_non_admin_permission_management(
    api_client, username, operation
):
    client = login(api_client)

    assert grant(
        client, "category", "document"
    ).status_code == 200

    permission_id = permissions(client)[0]["id"]

    client = switch_user(api_client, username)

    if operation == "list":
        response = client.get(
            "/api/permissions/" + USERNAME
        )

    elif operation == "grant":
        response = grant(
            client, "category", "catalog"
        )

    else:
        response = revoke(client, permission_id)

    assert response.status_code == 403

    client = switch_user(api_client, "testadmin")

    rows = permissions(client)

    assert len(rows) == 1
    assert rows[0]["id"] == permission_id
    assert rows[0]["target"] == "document"

    assert audit_count(
        api_client, "PERMISSION_GRANTED"
    ) == 1

    assert audit_count(
        api_client, "PERMISSION_REVOKED"
    ) == 0


@pytest.mark.parametrize("operation", [
    "list",
    "grant",
    "revoke"
])
def test_anonymous_permission_management(
    api_client, operation
):
    client = api_client["client"]

    if operation == "list":
        response = client.get(
            "/api/permissions/" + USERNAME
        )

    elif operation == "grant":
        response = grant(
            client, "category", "document"
        )

    else:
        response = revoke(client, 1)

    assert response.status_code == 401


def test_permission_audit_events(api_client):
    client = login(api_client)

    assert grant(
        client, "category", "document"
    ).status_code == 200

    permission_id = permissions(client)[0]["id"]

    assert revoke(
        client, permission_id
    ).status_code == 200

    assert audit_count(
        api_client, "PERMISSION_GRANTED"
    ) == 1

    assert audit_count(
        api_client, "PERMISSION_REVOKED"
    ) == 1


def test_record_permission_cleanup(environment):
    client = environment["client"]

    record_id = environment["documents"]["TEST-01"]

    assert grant(
        client, "record", record_id
    ).status_code == 200

    assert len(permissions(client)) == 1

    response = client.delete(
        "/api/records/" + str(record_id)
    )

    assert response.status_code == 200
    assert permissions(client) == []
