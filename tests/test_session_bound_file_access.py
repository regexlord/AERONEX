"""Isolated file authorization boundary regression."""

from contextlib import contextmanager

import pytest

from fastapi import HTTPException

from backend.documents import session_bound_file_access as access
from backend.documents.secure_storage import StorageAccessError


NAME = "a" * 32 + ".pdf"
PAYLOAD = b"AERONEX synthetic protected document"


class FakeConnection:

    def __init__(self, events):

        self.events = events
        self.rows = [(NAME, "document.pdf", "document")]

    def execute(self, sql, params):

        self.events.append("metadata")

        assert "main.records" in sql
        assert params == (1,)

        return self

    def fetchall(self):

        return self.rows


@pytest.fixture
def boundary(tmp_path, monkeypatch):

    events = []
    root = tmp_path / "files"
    root.mkdir()

    (root / NAME).write_bytes(PAYLOAD)

    connection = FakeConnection(events)

    def authorized_read(c, token, operation):

        assert c is connection
        assert token == "test-session"

        events.append("session")

        result = operation("synthetic-user")

        events.append("confirmation")
        events.append("transaction_complete")

        return result

    def authorize(c, user_id, record_ids):

        assert c is connection
        assert user_id == "synthetic-user"
        assert record_ids == (1,)

        events.append("permission")

        return (True,)

    original_open = access.open_windows_storage_file

    @contextmanager
    def tracked_open(storage_root, stored):

        events.append("physical_open")

        try:

            with original_open(
                storage_root, stored
            ) as stream:

                yield stream

        finally:

            events.append("physical_close")

    monkeypatch.setattr(
        access, "_authorized_read", authorized_read
    )

    monkeypatch.setattr(
        access, "authorize_records_v9", authorize
    )

    monkeypatch.setattr(
        access, "open_windows_storage_file", tracked_open
    )

    return connection, root, events


def open_file(boundary, record_id=1):

    connection, root, events = boundary

    return access.open_session_record_file(
        connection,
        "test-session",
        record_id,
        storage_root=root,
    )


def test_authorization_order(boundary):

    connection, root, events = boundary

    with open_file(boundary) as stream:

        assert events == [
            "session",
            "permission",
            "metadata",
            "physical_open",
            "confirmation",
            "transaction_complete",
        ]

        assert stream.read() == PAYLOAD

    assert stream.closed
    assert events[-1] == "physical_close"


@pytest.mark.parametrize(
    "record_id",
    (
        None, True, False, 0, -1, -100,
        "1", 1.0, b"1", [],
        9223372036854775808,
    ),
)
def test_invalid_record_id(boundary, record_id):

    connection, root, events = boundary

    with pytest.raises(HTTPException) as error:

        with open_file(boundary, record_id):
            pytest.fail("Invalid ID accepted")

    assert error.value.status_code == 404
    assert events == []


@pytest.mark.parametrize("status", (401, 403))
def test_session_rejection(boundary, monkeypatch, status):

    connection, root, events = boundary

    def reject(*args):

        events.append("session_rejected")
        raise HTTPException(status)

    monkeypatch.setattr(
        access, "_authorized_read", reject
    )

    with pytest.raises(HTTPException) as error:

        with open_file(boundary):
            pytest.fail("Invalid session accepted")

    assert error.value.status_code == status
    assert events == ["session_rejected"]


@pytest.mark.parametrize(
    "decisions",
    (
        (False,), (), (True, True),
        (1,), (None,), [True],
        True, None,
    ),
)
def test_permission_rejection(
    boundary, monkeypatch, decisions
):

    connection, root, events = boundary

    def reject(*args):

        events.append("permission")
        return decisions

    monkeypatch.setattr(
        access, "authorize_records_v9", reject
    )

    with pytest.raises(HTTPException) as error:

        with open_file(boundary):
            pytest.fail("Unauthorized file opened")

    assert error.value.status_code == 404
    assert events == ["session", "permission"]


@pytest.mark.parametrize(
    "rows",
    (
        [],
        [(NAME, "file.pdf", "topic")],
        [(NAME, None, "document")],
        [(NAME, "", "document")],
        [(NAME, " ", "document")],
        [(NAME, "file\x00.pdf", "document")],
        [(None, "file.pdf", "document")],
        [("../file.pdf", "file.pdf", "document")],
        [(NAME + ":stream", "file.pdf", "document")],
        [("a" * 32 + ".exe", "file.exe", "document")],
        [
            (NAME, "file.pdf", "document"),
            (NAME, "other.pdf", "document"),
        ],
    ),
)
def test_invalid_metadata(boundary, rows):

    connection, root, events = boundary
    connection.rows = rows

    with pytest.raises(HTTPException) as error:

        with open_file(boundary):
            pytest.fail("Invalid metadata accepted")

    assert error.value.status_code == 404

    assert events == [
        "session", "permission", "metadata"
    ]


def test_missing_physical_file(boundary):

    connection, root, events = boundary

    (root / NAME).unlink()

    with pytest.raises(HTTPException) as error:

        with open_file(boundary):
            pytest.fail("Missing file accepted")

    assert error.value.status_code == 404

    assert "transaction_complete" not in events


def test_storage_error_redaction(boundary, monkeypatch):

    @contextmanager
    def reject(*args):

        raise StorageAccessError("Private storage path")
        yield

    monkeypatch.setattr(
        access, "open_windows_storage_file", reject
    )

    with pytest.raises(HTTPException) as error:

        with open_file(boundary):
            pytest.fail("Storage failure ignored")

    assert error.value.status_code == 404
    assert "Private storage path" not in str(error.value)


@pytest.mark.parametrize(
    "failure",
    ("actor_confirmation", "transaction_completion"),
)
def test_post_open_failure_cleanup(
    boundary, monkeypatch, failure
):

    connection, root, events = boundary

    retained = []

    def interrupted(c, token, operation):

        stream = operation("synthetic-user")
        retained.append(stream)

        if failure == "actor_confirmation":
            raise HTTPException(403)

        raise RuntimeError("Synthetic transaction failure")

    monkeypatch.setattr(
        access, "_authorized_read", interrupted
    )

    expected = (
        HTTPException
        if failure == "actor_confirmation"
        else RuntimeError
    )

    with pytest.raises(expected):

        with open_file(boundary):
            pytest.fail("Failed transaction exposed file")

    assert len(retained) == 1
    assert retained[0].closed

    (root / NAME).unlink()
    root.rename(root.parent / "moved")


def test_consumer_failure_cleanup(boundary):

    connection, root, events = boundary

    with pytest.raises(RuntimeError):

        with open_file(boundary) as stream:

            assert stream.read(1)
            raise RuntimeError("Consumer failure")

    assert stream.closed
    assert events[-1] == "physical_close"

    (root / NAME).unlink()


def test_permission_engine_failure(
    boundary, monkeypatch
):

    connection, root, events = boundary

    def reject(*args):

        raise RuntimeError("Synthetic engine failure")

    monkeypatch.setattr(
        access, "authorize_records_v9", reject
    )

    with pytest.raises(RuntimeError):

        with open_file(boundary):
            pytest.fail("Engine failure ignored")

    assert "metadata" not in events
    assert "physical_open" not in events
