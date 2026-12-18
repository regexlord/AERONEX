import io
import pytest

from contextlib import contextmanager
from fastapi import HTTPException

from backend.database.provider import sqlite3

from backend.documents import authorized_http_delivery as delivery

from backend.documents.secure_storage import StorageAccessError
from backend.documents.http_file_policy import (
    build_file_response_policy,
)

STORED = "a" * 32
TOKEN = "synthetic-session"
USER = "synthetic-user"

SIGNATURES = {
    ".pdf": b"%PDF-1.7\nsynthetic",
    ".png": b"\x89PNG\r\n\x1a\nsynthetic",
    ".jpg": b"\xff\xd8\xffsynthetic",
    ".jpeg": b"\xff\xd8\xffsynthetic",
    ".webp": b"RIFF\x10\x00\x00\x00WEBPsynthetic",
}

CONTENTS = {
    **SIGNATURES,
    ".txt": b"Technical document",
    ".xml": b"<document/>",
    ".docx": b"PK\x03\x04synthetic",
    ".xlsx": b"PK\x03\x04synthetic",
}


@pytest.fixture
def environment(tmp_path, monkeypatch):
    c = sqlite3.connect(":memory:")
    c.execute("PRAGMA foreign_keys=ON")

    c.execute("""
        CREATE TABLE records (
            id INTEGER PRIMARY KEY,
            stored TEXT,
            filename TEXT,
            kind TEXT
        )
    """)

    c.execute("""
        CREATE TABLE s1000d_media (
            id TEXT PRIMARY KEY,
            stored TEXT
        )
    """)

    c.commit()

    events = []
    handles = []
    state = {
        "decision": (True,),
        "session_status": None,
        "post_open_status": None,
    }

    def authorized_read(connection, token, operation):
        assert connection is c
        assert not c.in_transaction

        events.append("session")

        if state["session_status"] is not None:
            raise HTTPException(state["session_status"])

        assert token == TOKEN

        c.execute("BEGIN")

        try:
            result = operation(USER)

            events.append("confirmation")

            if state["post_open_status"] is not None:
                raise HTTPException(
                    state["post_open_status"]
                )

            c.commit()
            events.append("commit")
            return result

        except BaseException:
            c.rollback()
            events.append("rollback")
            raise

    def authorize(connection, user_id, record_ids):
        assert connection is c
        assert c.in_transaction
        assert user_id == USER

        events.append("permission")

        return state["decision"]

    original_binding = delivery.require_unique_file_binding
    original_open = delivery.open_windows_storage_file

    def binding(connection, record_id, stored_name):
        assert c.in_transaction
        events.append("binding")

        return original_binding(
            connection,
            record_id,
            stored_name,
        )

    @contextmanager
    def physical_open(storage_root, stored_name):
        assert c.in_transaction
        events.append("physical_open")

        with original_open(
            storage_root,
            stored_name,
        ) as stream:
            handles.append(stream)
            yield stream

    monkeypatch.setattr(
        delivery, "_authorized_read", authorized_read
    )

    monkeypatch.setattr(
        delivery, "authorize_records_v9", authorize
    )

    # This unit fixture deliberately uses a minimal synthetic schema.
    # The real schema dispatcher is exercised by integration tests.
    from backend.database import unified_migration_v5

    def synthetic_schema_state(connection):
        assert connection is c
        assert c.in_transaction
        return "UNIFIED_V5"

    monkeypatch.setattr(
        unified_migration_v5,
        "schema_state",
        synthetic_schema_state,
    )

    monkeypatch.setattr(
        delivery, "require_unique_file_binding", binding
    )

    monkeypatch.setattr(
        delivery, "open_windows_storage_file", physical_open
    )

    storage = tmp_path / "storage"
    storage.mkdir()

    def add_file(
        extension=".pdf",
        *,
        content=None,
        filename=None,
        kind="document",
    ):
        stored_name = STORED + extension

        if content is None:
            content = CONTENTS[extension]

        if filename is None:
            filename = "manual" + extension

        c.execute(
            "INSERT INTO records VALUES(?,?,?,?)",
            (1, stored_name, filename, kind),
        )

        c.commit()

        path = storage / stored_name
        path.write_bytes(content)

        return path, content

    def open_file(record_id=1, mode="preview"):
        return delivery.open_authorized_http_file(
            c,
            TOKEN,
            record_id,
            storage_root=storage,
            mode=mode,
        )

    try:
        yield {
            "connection": c,
            "events": events,
            "handles": handles,
            "state": state,
            "storage": storage,
            "add": add_file,
            "open": open_file,
        }
    finally:
        c.close()


def assert_rejected(environment, status=404, **kwargs):
    with pytest.raises(HTTPException) as error:
        with environment["open"](**kwargs):
            pytest.fail("Unauthorized delivery")

    assert error.value.status_code == status

    assert all(
        stream.closed
        for stream in environment["handles"]
    )

    assert not environment["connection"].in_transaction


@pytest.mark.parametrize("extension", sorted(CONTENTS))
@pytest.mark.parametrize("mode", ["preview", "download"])
def test_authorized_delivery(environment, extension, mode):
    path, content = environment["add"](extension)

    with environment["open"](mode=mode) as result:
        assert not result.stream.closed
        assert result.size == len(content)

        expected = build_file_response_policy(
            path.name,
            "manual" + extension,
            len(content),
            mode=mode,
        )

        assert result.policy == expected
        assert b"".join(result.iter_chunks()) == content

        assert not environment[
            "connection"
        ].in_transaction

        assert environment["events"] == [
            "session",
            "permission",
            "binding",
            "physical_open",
            "confirmation",
            "commit",
        ]

    assert result.stream.closed


@pytest.mark.parametrize("status", [401, 403])
def test_session_rejection(environment, status):
    environment["add"]()
    environment["state"]["session_status"] = status

    assert_rejected(environment, status)

    assert environment["events"] == ["session"]


@pytest.mark.parametrize("decision", [
    None, True, False, (), (False,),
    (1,), [True], (True, True),
])
def test_permission_rejection(environment, decision):
    environment["add"]()
    environment["state"]["decision"] = decision

    assert_rejected(environment)

    assert environment["events"] == [
        "session", "permission", "rollback",
    ]


@pytest.mark.parametrize("record_id", [
    None, True, False, 0, -1,
    "1", 1.0, 9223372036854775808,
])
def test_invalid_record_id(environment, record_id):
    environment["add"]()

    assert_rejected(
        environment,
        record_id=record_id,
    )

    assert environment["events"] == []


@pytest.mark.parametrize("mode", [
    None, True, "", "inline", "PREVIEW",
])
def test_invalid_mode(environment, mode):
    environment["add"]()

    assert_rejected(
        environment,
        status=400,
        mode=mode,
    )

    assert environment["events"] == []


@pytest.mark.parametrize("stored_name", [
    STORED + ".pdf",
    STORED.upper() + ".pdf",
    STORED + ".PDF",
])
def test_duplicate_record_binding(environment, stored_name):
    environment["add"]()
    c = environment["connection"]

    c.execute(
        "INSERT INTO records VALUES(?,?,?,?)",
        (2, stored_name, "other.pdf", "document"),
    )

    c.commit()

    assert_rejected(environment)

    assert "physical_open" not in environment["events"]


@pytest.mark.parametrize("stored_name", [
    STORED + ".pdf",
    STORED.upper() + ".pdf",
    STORED + ".PDF",
])
def test_cross_module_binding(environment, stored_name):
    environment["add"]()
    c = environment["connection"]

    c.execute(
        "INSERT INTO s1000d_media VALUES(?,?)",
        ("media-1", stored_name),
    )

    c.commit()

    assert_rejected(environment)

    assert "physical_open" not in environment["events"]


@pytest.mark.parametrize("filename", [
    "../manual.pdf",
    "manual.exe",
    "manual\r\n.pdf",
    "CON.pdf",
    "manual\u202e.pdf",
])
def test_unsafe_filename(environment, filename):
    environment["add"](filename=filename)

    assert_rejected(environment)

    assert "physical_open" not in environment["events"]


@pytest.mark.parametrize("kind", ["topic", "unknown", ""])
def test_invalid_kind(environment, kind):
    environment["add"](kind=kind)

    assert_rejected(environment)

    assert "physical_open" not in environment["events"]


def test_missing_record(environment):
    assert_rejected(environment)

    assert "physical_open" not in environment["events"]


def test_missing_file(environment):
    path, _ = environment["add"]()
    path.unlink()

    assert_rejected(environment)


@pytest.mark.parametrize("extension", sorted(SIGNATURES))
@pytest.mark.parametrize("content", [
    b"",
    b"<html>synthetic</html>",
    b"invalid signature",
])
def test_invalid_preview_signature(
    environment, extension, content
):
    environment["add"](
        extension,
        content=content,
    )

    assert_rejected(environment)

    assert len(environment["handles"]) == 1
    assert environment["handles"][0].closed


@pytest.mark.parametrize("extension", sorted(SIGNATURES))
def test_download_is_attachment(environment, extension):
    _, content = environment["add"](
        extension,
        content=b"synthetic unvalidated content",
    )

    with environment["open"](
        mode="download"
    ) as result:
        assert result.policy.as_headers()[
            "Content-Disposition"
        ].startswith("attachment;")

        assert b"".join(result.iter_chunks()) == content


@pytest.mark.parametrize("status", [401, 403, 500])
def test_post_open_cleanup(environment, status):
    environment["add"]()

    environment["state"][
        "post_open_status"
    ] = status

    assert_rejected(environment, status)

    assert len(environment["handles"]) == 1
    assert environment["handles"][0].closed


def test_consumer_failure_cleanup(environment):
    environment["add"]()

    with pytest.raises(RuntimeError):
        with environment["open"]() as result:
            assert not result.stream.closed
            raise RuntimeError("Synthetic consumer failure")

    assert result.stream.closed


@pytest.mark.parametrize("size", [
    0, 1, 65535, 65536, 65537, 131072, 131073,
])
def test_chunk_boundaries(environment, size):
    content = b"x" * size

    environment["add"](
        ".txt",
        content=content,
    )

    with environment["open"](
        mode="download"
    ) as result:
        chunks = list(result.iter_chunks())

        assert all(
            0 < len(chunk) <= delivery.CHUNK_SIZE
            for chunk in chunks
        )

        assert b"".join(chunks) == content
        assert result.size == size


@pytest.mark.parametrize("actual,declared", [
    (b"", 1),
    (b"x", 2),
    (b"xy", 1),
    (b"x", 0),
])
def test_stream_length_mismatch(actual, declared):
    policy = build_file_response_policy(
        STORED + ".txt",
        "manual.txt",
        declared,
        mode="download",
    )

    with io.BytesIO(actual) as stream:
        result = delivery.AuthorizedFileDelivery(
            stream=stream,
            policy=policy,
            size=declared,
        )

        with pytest.raises(StorageAccessError):
            list(result.iter_chunks())


def test_metadata_not_exposed(environment):
    environment["add"]()

    with environment["open"]() as result:
        headers = result.policy.as_headers()

        assert STORED not in str(headers)
        assert TOKEN not in str(headers)
        assert USER not in str(headers)

        assert str(environment["storage"]) not in str(headers)


def test_unrelated_binding_allowed(environment):
    environment["add"]()
    c = environment["connection"]

    c.execute(
        "INSERT INTO records VALUES(?,?,?,?)",
        (2, "b" * 32 + ".pdf", "other.pdf", "document"),
    )

    c.execute(
        "INSERT INTO s1000d_media VALUES(?,?)",
        ("media-2", "c" * 32 + ".pdf"),
    )

    c.commit()

    with environment["open"]() as result:
        assert result.stream.read().startswith(b"%PDF-")


def test_repeat_request_rechecks_permission(environment):
    environment["add"]()

    with environment["open"]() as result:
        assert result.stream.read().startswith(b"%PDF-")

    assert result.stream.closed

    environment["state"]["decision"] = (False,)

    assert_rejected(environment)

    assert len(environment["handles"]) == 1
