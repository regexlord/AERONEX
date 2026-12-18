import hashlib
import sqlite3

from contextlib import contextmanager

import pytest

from fastapi import HTTPException

from backend.s1000d import session_services as service
from backend.s1000d.repository import RepositoryError


XML = b"<dmodule><content/></dmodule>"
CHECKSUM = hashlib.sha256(XML).hexdigest()


@pytest.fixture
def database():

    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row

    connection.executescript('''
        CREATE TABLE s1000d_modules (
            id TEXT PRIMARY KEY,
            dmc TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE s1000d_revisions (
            id TEXT PRIMARY KEY,
            module_id TEXT NOT NULL,
            issue_number TEXT NOT NULL,
            in_work TEXT NOT NULL,
            language TEXT NOT NULL,
            country TEXT NOT NULL,
            title TEXT NOT NULL,
            checksum TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            xml_content BLOB NOT NULL,
            FOREIGN KEY(module_id)
                REFERENCES s1000d_modules(id)
        );
    ''')

    connection.execute("PRAGMA foreign_keys=ON")

    connection.execute(
        "INSERT INTO s1000d_modules VALUES (?,?,?)",
        ("module-1", "DMC-SYNTHETIC", "2026-12-10")
    )

    connection.execute(
        "INSERT INTO s1000d_revisions "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (
            "revision-1",
            "module-1",
            "001",
            "00",
            "en",
            "US",
            "Synthetic data module",
            CHECKSUM,
            "draft",
            "2026-12-10",
            XML,
        )
    )

    connection.commit()

    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture
def identity(monkeypatch):

    state = {
        "role": "01",
        "valid": True,
        "calls": 0,
        "locked": False,
    }

    @contextmanager
    def coordination():

        assert not state["locked"]
        state["locked"] = True

        try:
            yield
        finally:
            state["locked"] = False

    def resolve(connection, token):

        assert connection.in_transaction
        assert state["locked"]

        state["calls"] += 1

        if token != "synthetic-token" or not state["valid"]:
            raise HTTPException(401)

        return {
            "user_id": "synthetic-user",
            "name": "Synthetic User",
            "role": state["role"],
        }

    monkeypatch.setattr(
        service.sessions.session_manager,
        "coordination",
        coordination,
    )

    monkeypatch.setattr(
        service.sessions,
        "resolve_current_actor",
        resolve,
    )

    return state


OPERATIONS = (
    ("list_session_modules", ()),
    ("list_session_revisions", ("module-1",)),
    ("get_session_revision", ("revision-1",)),
    ("get_session_revision_xml", ("revision-1",)),
)


def test_modules(database, identity):

    result = service.list_session_modules(
        database, "synthetic-token"
    )

    assert len(result) == 1
    assert result[0]["id"] == "module-1"
    assert result[0]["revision_count"] == 1
    assert identity["calls"] == 2
    assert not database.in_transaction
    assert not identity["locked"]


def test_revisions(database, identity):

    result = service.list_session_revisions(
        database, "synthetic-token", "module-1"
    )

    assert len(result) == 1
    assert result[0]["id"] == "revision-1"
    assert result[0]["status"] == "draft"
    assert identity["calls"] == 2


def test_revision_metadata(database, identity):

    result = service.get_session_revision(
        database, "synthetic-token", "revision-1"
    )

    assert result["checksum"] == CHECKSUM
    assert result["module_id"] == "module-1"
    assert identity["calls"] == 2


def test_xml_integrity(database, identity):

    result = service.get_session_revision_xml(
        database, "synthetic-token", "revision-1"
    )

    assert result == XML
    assert identity["calls"] == 2


@pytest.mark.parametrize("name,args", OPERATIONS)
@pytest.mark.parametrize("role", ["02", "03", "invalid"])
def test_unauthorized_database_reads(
    database, identity, name, args, role
):

    identity["role"] = role

    statements = []
    database.set_trace_callback(statements.append)

    with pytest.raises(HTTPException) as error:

        getattr(service, name)(
            database, "synthetic-token", *args
        )

    assert error.value.status_code == 403

    assert not any(
        "S1000D_" in sql.upper()
        for sql in statements
    )

    assert not database.in_transaction
    assert not identity["locked"]


@pytest.mark.parametrize("name,args", OPERATIONS)
def test_invalid_session(database, identity, name, args):

    statements = []
    database.set_trace_callback(statements.append)

    with pytest.raises(HTTPException) as error:

        getattr(service, name)(
            database, "invalid-token", *args
        )

    assert error.value.status_code == 401

    assert not any(
        "S1000D_" in sql.upper()
        for sql in statements
    )

    assert not database.in_transaction


def test_corrupted_xml_rejected(database, identity):

    database.execute(
        "UPDATE s1000d_revisions "
        "SET xml_content=? WHERE id=?",
        (b"corrupted", "revision-1")
    )

    database.commit()

    with pytest.raises(
        RepositoryError,
        match="XML checksum mismatch"
    ):

        service.get_session_revision_xml(
            database, "synthetic-token", "revision-1"
        )

    assert not database.in_transaction
    assert not identity["locked"]


def test_missing_revision(database, identity):

    with pytest.raises(RepositoryError):

        service.get_session_revision(
            database, "synthetic-token", "missing"
        )

    assert not database.in_transaction


def test_missing_xml(database, identity):

    with pytest.raises(RepositoryError):

        service.get_session_revision_xml(
            database, "synthetic-token", "missing"
        )

    assert not database.in_transaction


def test_existing_transaction_preserved(
    database, identity
):

    database.execute("BEGIN")

    with pytest.raises(
        RuntimeError,
        match="Idle connection required"
    ):

        service.list_session_modules(
            database, "synthetic-token"
        )

    assert database.in_transaction
    assert identity["calls"] == 0

    database.rollback()


def test_read_failure_cleanup(database, identity):

    database.execute("DROP TABLE s1000d_revisions")
    database.commit()

    with pytest.raises(sqlite3.Error):

        service.list_session_modules(
            database, "synthetic-token"
        )

    assert not database.in_transaction
    assert not identity["locked"]
