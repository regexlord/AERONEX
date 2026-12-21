from backend.database.provider import sqlite3
from contextlib import closing

import pytest

pytestmark = pytest.mark.integration

FILE_CONTENT = b"AERONEX synthetic technical document\n"


def login(api_client, name="testadmin"):
    client = api_client["client"]

    response = client.post(
        "/api/login",
        json={
            "name": name,
            "password": api_client["password"]
        }
    )

    assert response.status_code == 200
    return client


@pytest.fixture
def admin(api_client):
    return login(api_client)


def payload(
    code="TEST",
    title="Test platform",
    kind="topic",
    platform="",
    part="",
    restricted=0
):
    return {
        "code": code,
        "title": title,
        "kind": kind,
        "platform": platform,
        "part": part,
        "restricted": restricted
    }


def create_topic(client, code="TEST", title="Test platform"):
    response = client.post(
        "/api/records",
        json=payload(code, title)
    )

    assert response.status_code == 200


def get_records(client, query=""):
    response = client.get(
        "/api/records",
        params={"q": query}
    )

    assert response.status_code == 200
    return response.json()


def upload(
    client,
    code="TEST",
    filename="manual.txt",
    content=FILE_CONTENT
):
    return client.post(
        "/api/upload",
        data=payload(
            code,
            "Technical manual",
            "document",
            "Aircraft",
            "Electrical"
        ),
        files={
            "file": (
                filename,
                content,
                "application/octet-stream"
            )
        }
    )


def stored_record(api_client, record_id):
    with closing(sqlite3.connect(
        api_client["database"]
    )) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute(
            "SELECT * FROM records WHERE id=?",
            (record_id,)
        ).fetchone()

        return dict(row) if row else None


def test_empty_record_list(admin):
    assert get_records(admin) == []


def test_create_root_topic(admin):
    create_topic(admin)

    records = get_records(admin)

    assert len(records) == 1
    assert records[0]["code"] == "TEST"
    assert records[0]["kind"] == "topic"


def test_create_child_topic(admin):
    create_topic(admin)
    create_topic(admin, "TEST-01", "Electrical")

    assert {
        item["code"] for item in get_records(admin)
    } == {"TEST", "TEST-01"}


def test_create_document_record(admin):
    create_topic(admin)

    response = admin.post(
        "/api/records",
        json=payload(
            "TEST",
            "Document metadata",
            "document"
        )
    )

    assert response.status_code == 200

    assert {
        item["kind"] for item in get_records(admin)
    } == {"topic", "document"}


def test_duplicate_topic_rejected(admin):
    create_topic(admin)

    response = admin.post(
        "/api/records",
        json=payload()
    )

    assert response.status_code in (400, 409)
    assert len(get_records(admin)) == 1


def test_missing_parent_rejected(admin):
    response = admin.post(
        "/api/records",
        json=payload("TEST-01")
    )

    assert response.status_code in (400, 409)
    assert get_records(admin) == []


def test_document_without_topic_rejected(admin):
    response = admin.post(
        "/api/records",
        json=payload(
            "TEST",
            "Missing topic",
            "document"
        )
    )

    assert response.status_code in (400, 409)
    assert get_records(admin) == []


def test_invalid_code_rejected(admin):
    response = admin.post(
        "/api/records",
        json=payload("TEST--01")
    )

    assert response.status_code == 400
    assert get_records(admin) == []


def test_invalid_kind_rejected(admin):
    response = admin.post(
        "/api/records",
        json=payload(kind="invalid")
    )

    assert response.status_code == 400
    assert get_records(admin) == []


def test_ten_level_hierarchy(admin):
    parts = ["TEST"] + ["01"] * 9

    for depth in range(1, 11):
        create_topic(
            admin,
            "-".join(parts[:depth]),
            "Level " + str(depth)
        )

    records = get_records(admin)

    assert len(records) == 10

    assert max(
        len(item["code"].split("-"))
        for item in records
    ) == 10


def test_eleven_level_hierarchy_rejected(admin):
    parts = ["TEST"] + ["01"] * 10

    for depth in range(1, 11):
        create_topic(
            admin,
            "-".join(parts[:depth])
        )

    response = admin.post(
        "/api/records",
        json=payload("-".join(parts))
    )

    assert response.status_code == 400
    assert len(get_records(admin)) == 10


@pytest.mark.parametrize("query", [
    "TEST-01",
    "hydraulic",
    "aircraft",
    "actuator"
])
def test_record_search(admin, query):
    create_topic(admin)
    create_topic(admin, "TEST-01", "Subsystem")

    response = admin.post(
        "/api/records",
        json=payload(
            "TEST-01",
            "Hydraulic maintenance",
            "document",
            "Aircraft",
            "Actuator"
        )
    )

    assert response.status_code == 200

    records = get_records(admin, query)

    assert records

    assert any(
        item["title"] == "Hydraulic maintenance"
        for item in records
    )

    for item in records:
        assert any(
            query.casefold() in str(
                item.get(field) or ""
            ).casefold()
            for field in (
                "code", "title", "platform", "part"
            )
        )


def test_upload_document(admin, api_client):
    create_topic(admin)

    assert upload(admin).status_code == 200

    document = next(
        item for item in get_records(admin)
        if item["kind"] == "document"
    )

    assert document["filename"] == "manual.txt"

    row = stored_record(
        api_client, document["id"]
    )

    assert row["stored"] != "manual.txt"

    path = api_client["files"] / row["stored"]

    assert path.is_file()
    assert path.read_bytes() == FILE_CONTENT


def test_download_document(admin):
    create_topic(admin)

    assert upload(admin).status_code == 200

    document = next(
        item for item in get_records(admin)
        if item["kind"] == "document"
    )

    response = admin.get(
        "/api/file/" + str(document["id"])
    )

    assert response.status_code == 200
    assert response.content == FILE_CONTENT


def test_download_security_headers(admin):
    create_topic(admin)

    assert upload(admin).status_code == 200

    document = next(
        item for item in get_records(admin)
        if item["kind"] == "document"
    )

    response = admin.get(
        "/api/file/" + str(document["id"])
    )

    assert response.status_code == 200

    assert response.headers[
        "x-content-type-options"
    ] == "nosniff"

    assert "no-store" in response.headers[
        "cache-control"
    ]

    assert "private" in response.headers[
        "cache-control"
    ]

    assert "attachment" in response.headers[
        "content-disposition"
    ]


@pytest.mark.parametrize("filename", [
    "unsupported.exe",
    "unsupported.zip",
    "unsupported.html"
])
def test_unsupported_extension(
    admin, api_client, filename
):
    create_topic(admin)

    response = upload(
        admin,
        filename=filename
    )

    assert response.status_code == 400
    assert len(get_records(admin)) == 1
    assert not list(api_client["files"].iterdir())


def test_failed_upload_cleanup(admin, api_client):
    response = upload(admin, code="MISSING")

    assert response.status_code in (400, 409)
    assert get_records(admin) == []
    assert not list(api_client["files"].iterdir())


def test_missing_file_returns_404(admin):
    response = admin.get("/api/file/999999")

    assert response.status_code == 404


def test_delete_empty_topic(admin):
    create_topic(admin)

    record = get_records(admin)[0]

    response = admin.delete(
        "/api/records/" + str(record["id"])
    )

    assert response.status_code == 200
    assert get_records(admin) == []


def test_delete_parent_with_children_rejected(admin):
    create_topic(admin)
    create_topic(admin, "TEST-01")

    parent = next(
        item for item in get_records(admin)
        if item["code"] == "TEST"
    )

    response = admin.delete(
        "/api/records/" + str(parent["id"])
    )

    assert response.status_code == 409
    assert len(get_records(admin)) == 2


def test_delete_topic_with_document_rejected(admin):
    create_topic(admin)

    assert upload(admin).status_code == 200

    topic = next(
        item for item in get_records(admin)
        if item["kind"] == "topic"
    )

    response = admin.delete(
        "/api/records/" + str(topic["id"])
    )

    assert response.status_code == 409
    assert len(get_records(admin)) == 2


def test_delete_missing_record(admin):
    response = admin.delete("/api/records/999999")

    assert response.status_code == 404


@pytest.mark.security
@pytest.mark.parametrize("name", [
    "testviewer",
    "testlimited"
])
@pytest.mark.parametrize("operation", [
    "create",
    "upload",
    "delete"
])
def test_non_admin_write_denied(
    api_client, name, operation
):
    client = login(api_client)

    create_topic(client)

    record = get_records(client)[0]

    assert client.post(
        "/api/logout"
    ).status_code == 200

    client = login(api_client, name)

    if operation == "create":
        response = client.post(
            "/api/records",
            json=payload("UNAUTHORIZED")
        )

    elif operation == "upload":
        response = upload(client)

    else:
        response = client.delete(
            "/api/records/" + str(record["id"])
        )

    assert response.status_code == 403

    assert client.post(
        "/api/logout"
    ).status_code == 200

    client = login(api_client)

    records = get_records(client)

    assert len(records) == 1
    assert records[0]["id"] == record["id"]
    assert not list(api_client["files"].iterdir())


def test_viewer_can_read_records(api_client):
    client = login(api_client)

    create_topic(client)

    assert upload(client).status_code == 200

    document = next(
        item for item in get_records(client)
        if item["kind"] == "document"
    )

    assert client.post(
        "/api/logout"
    ).status_code == 200

    client = login(api_client, "testviewer")

    assert len(get_records(client)) == 2

    response = client.get(
        "/api/file/" + str(document["id"])
    )

    assert response.status_code == 200
    assert response.content == FILE_CONTENT


def test_limited_default_deny(api_client):
    client = login(api_client)

    create_topic(client)

    assert upload(client).status_code == 200

    document = next(
        item for item in get_records(client)
        if item["kind"] == "document"
    )

    authorized = client.get(
        "/api/file/" + str(document["id"])
    )
    assert authorized.status_code == 200
    assert authorized.content == FILE_CONTENT

    assert client.post(
        "/api/logout"
    ).status_code == 200

    client = login(api_client, "testlimited")

    assert get_records(client) == []

    response = client.get(
        "/api/file/" + str(document["id"])
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Record not found"
    assert FILE_CONTENT not in response.content

    with closing(sqlite3.connect(
        api_client["database"]
    )) as connection:

        denied = connection.execute(
            "SELECT COUNT(*) FROM audit_logs "
            "WHERE module=? AND action=? "
            "AND result=? AND target_id=?",
            (
                "documents",
                "FILE_ACCESS_DENIED",
                "denied",
                str(document["id"])
            )
        ).fetchone()[0]

        assert denied == 1

    assert stored_record(
        api_client, document["id"]
    ) is not None
