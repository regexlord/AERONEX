import re
from backend.database.provider import sqlite3

from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from backend.documents import routes

from test_api_documents import (
    login,
    create_topic,
    get_records,
    upload,
    stored_record,
    FILE_CONTENT
)


pytestmark = [
    pytest.mark.integration,
    pytest.mark.security
]


def documents(client):
    return [
        row for row in get_records(client)
        if row["kind"] == "document"
    ]


def download(client, record_id):
    return client.get(
        "/api/file/" + str(record_id)
    )


@pytest.fixture
def storage_environment(api_client):
    client = login(api_client)

    create_topic(client)

    assert upload(client).status_code == 200

    records = documents(client)

    assert len(records) == 1

    record = stored_record(
        api_client, records[0]["id"]
    )

    return client, record


@pytest.mark.parametrize(
    "mode",
    ["relative", "windows_relative", "absolute"]
)
def test_storage_root_escape_blocked(
    api_client,
    storage_environment,
    mode
):
    client, record = storage_environment

    outside = (
        api_client["files"].parent
        / "outside-sentinel.txt"
    )

    secret = b"SYNTHETIC-OUTSIDE-STORAGE-DATA"

    outside.write_bytes(secret)

    assert download(
        client, record["id"]
    ).status_code == 200

    if mode == "relative":
        stored = "../outside-sentinel.txt"

    elif mode == "windows_relative":
        stored = "..\\outside-sentinel.txt"

    else:
        stored = str(outside.resolve())

    with closing(sqlite3.connect(
        api_client["database"]
    )) as connection:

        connection.execute(
            "UPDATE records SET stored=? WHERE id=?",
            (stored, record["id"])
        )

        connection.commit()

    response = download(client, record["id"])

    assert response.status_code == 404
    assert secret not in response.content
    assert outside.read_bytes() == secret


@pytest.mark.parametrize(
    "filename",
    [
        "../manual.txt",
        "../../manual.txt"
    ]
)
def test_upload_filename_cannot_escape_storage(
    api_client, filename
):
    client = login(api_client)

    create_topic(client)

    response = upload(
        client,
        filename=filename
    )

    assert response.status_code == 200

    record = stored_record(
        api_client, documents(client)[0]["id"]
    )

    assert re.fullmatch(
        r"[0-9a-f]{32}\.txt",
        record["stored"]
    )

    target = api_client["files"] / record["stored"]

    assert target.resolve().parent == (
        api_client["files"].resolve()
    )

    assert target.read_bytes() == FILE_CONTENT
    assert len(list(api_client["files"].iterdir())) == 1

    assert not (
        api_client["files"].parent / "manual.txt"
    ).exists()


def test_same_filename_storage_isolation(api_client):
    client = login(api_client)

    create_topic(client)

    first = b"First synthetic document"
    second = b"Second synthetic document"

    assert upload(
        client,
        filename="manual.txt",
        content=first
    ).status_code == 200

    assert upload(
        client,
        filename="manual.txt",
        content=second
    ).status_code == 200

    records = documents(client)

    assert len(records) == 2

    rows = [
        stored_record(api_client, row["id"])
        for row in records
    ]

    assert rows[0]["stored"] != rows[1]["stored"]

    contents = set()

    for row in rows:

        target = api_client["files"] / row["stored"]

        assert target.is_file()

        response = download(client, row["id"])

        assert response.status_code == 200
        assert response.content == target.read_bytes()

        contents.add(response.content)

    assert contents == {first, second}


def test_storage_collision_does_not_overwrite(
    api_client,
    storage_environment,
    monkeypatch
):
    client, record = storage_environment

    target = api_client["files"] / record["stored"]

    before = target.read_bytes()

    token = target.stem

    with monkeypatch.context() as patch:

        patch.setattr(
            routes.secrets,
            "token_hex",
            lambda size: token
        )

        with pytest.raises(FileExistsError):

            upload(
                client,
                filename="replacement.txt",
                content=b"Replacement data"
            )

    assert target.read_bytes() == before
    assert len(documents(client)) == 1
    assert len(list(api_client["files"].iterdir())) == 1


def test_upload_audit_failure_rolls_back(
    api_client,
    monkeypatch
):
    client = login(api_client)

    create_topic(client)

    original = routes.log_event

    def fail_upload_audit(connection, **kwargs):

        if kwargs.get("action") == "FILE_UPLOADED":
            raise RuntimeError(
                "Synthetic upload audit failure"
            )

        return original(connection, **kwargs)

    with monkeypatch.context() as patch:

        patch.setattr(
            routes,
            "log_event",
            fail_upload_audit
        )

        with pytest.raises(
            RuntimeError,
            match="Synthetic upload audit failure"
        ):
            upload(client)

    assert documents(client) == []
    assert len(get_records(client)) == 1
    assert not list(api_client["files"].iterdir())

    with closing(sqlite3.connect(
        api_client["database"]
    )) as connection:

        count = connection.execute(
            "SELECT COUNT(*) FROM audit_logs "
            "WHERE action=?",
            ("FILE_UPLOADED",)
        ).fetchone()[0]

        assert count == 0


def test_anonymous_direct_file_access_denied(
    api_client,
    storage_environment
):
    from main import app

    client, record = storage_environment

    authorized = download(client, record["id"])

    assert authorized.status_code == 200
    assert authorized.content == FILE_CONTENT

    with TestClient(app) as anonymous:

        response = download(
            anonymous, record["id"]
        )

        assert response.status_code == 401
        assert FILE_CONTENT not in response.content


def test_oversized_upload_cleanup(
    api_client,
    tmp_path
):
    from test_api_documents import payload

    client = login(api_client)

    create_topic(client)

    oversized = tmp_path / "oversized.txt"

    limit = 100 * 1024 * 1024

    with oversized.open("wb") as handle:
        handle.truncate(limit + 1)

    try:

        with oversized.open("rb") as handle:

            response = client.post(
                "/api/upload",
                data=payload(
                    "TEST",
                    "Oversized synthetic document",
                    "document"
                ),
                files={
                    "file": (
                        "oversized.txt",
                        handle,
                        "application/octet-stream"
                    )
                }
            )

        assert response.status_code == 413

        assert documents(client) == []
        assert len(get_records(client)) == 1
        assert not list(api_client["files"].iterdir())

    finally:
        oversized.unlink(missing_ok=True)
