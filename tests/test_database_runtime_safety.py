"""Regression tests for the central SQLite runtime safety policy."""

import hashlib
import json
from backend.database.provider import sqlite3

from contextlib import closing
from pathlib import Path

import pytest

from backend.database.db import db
from backend.database import runtime_safety as safety
from backend.database.transactions import (
    read_transaction,
    write_transaction
)


@pytest.fixture
def database_path(tmp_path):
    return tmp_path / "runtime_safety_test.db"


@pytest.fixture
def connection(database_path):

    with closing(db(database_path)) as active:

        active.execute(
            "CREATE TABLE probe ("
            "id INTEGER PRIMARY KEY, "
            "value TEXT NOT NULL)"
        )

        active.commit()

        yield active


class FakeCursor:

    def __init__(self, row, error=None):
        self.row = row
        self.error = error

    def fetchone(self):

        if self.error is not None:
            raise self.error

        return self.row


class FakeConnection:
    """Synthetic connection; no actual SQLite SQL is executed."""

    def __init__(
        self,
        row=(0,),
        active=False,
        execute_error=None,
        fetch_error=None
    ):

        self.row = row
        self.in_transaction = active
        self.execute_error = execute_error
        self.fetch_error = fetch_error
        self.statements = []

    def execute(self, sql):

        self.statements.append(sql)

        assert sql == "PRAGMA query_only"

        if self.execute_error is not None:
            raise self.execute_error

        return FakeCursor(
            self.row,
            self.fetch_error
        )

    def commit(self):
        raise AssertionError("Unexpected commit")

    def rollback(self):
        raise AssertionError("Unexpected rollback")

    def close(self):
        raise AssertionError("Unexpected close")


@pytest.mark.unit
def test_runtime_policy_constants():

    assert safety.MINIMUM_WAL_SQLITE_VERSION == (
        3, 51, 3
    )

    assert safety.RUNTIME_SAFETY_POLICY_VERSION == (
        "1.0.0"
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "error_class",
    [
        safety.UnsafeSQLiteRuntimeError,
        safety.UnsafeConnectionStateError
    ]
)
def test_exception_hierarchy(error_class):

    assert issubclass(
        error_class,
        safety.RuntimeSafetyError
    )

    assert issubclass(
        error_class,
        RuntimeError
    )


@pytest.mark.unit
def test_actual_runtime_version():

    assert safety.get_sqlite_runtime_version() == (
        sqlite3.sqlite_version_info
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "version",
    [
        (0, 0, 0),
        (3, 37, 2),
        (3, 51, 2),
        (3, 51, 3),
        (3, 52, 0),
        (4, 0, 0)
    ]
)
def test_valid_runtime_version(monkeypatch, version):

    monkeypatch.setattr(
        sqlite3,
        "sqlite_version_info",
        version
    )

    assert safety.get_sqlite_runtime_version() == version


INVALID_VERSIONS = [
    None,
    "",
    "3.51.3",
    35103,
    [3, 51, 3],
    (),
    (3,),
    (3, 51),
    (3, 51, 3, 0),
    (-1, 51, 3),
    (3, -1, 3),
    (3, 51, -1),
    (True, 51, 3),
    (3, True, 3),
    (3, 51, False),
    (3.0, 51, 3),
    (3, "51", 3),
    (3, 51, None)
]


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "version",
    INVALID_VERSIONS
)
def test_invalid_runtime_version(
    monkeypatch, version
):

    monkeypatch.setattr(
        sqlite3,
        "sqlite_version_info",
        version
    )

    with pytest.raises(
        safety.UnsafeSQLiteRuntimeError,
        match="Invalid SQLite runtime version"
    ):
        safety.get_sqlite_runtime_version()


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "version",
    INVALID_VERSIONS
)
def test_invalid_runtime_fails_closed(
    monkeypatch, version
):

    monkeypatch.setattr(
        sqlite3,
        "sqlite_version_info",
        version
    )

    assert safety.is_wal_runtime_approved() is False

    with pytest.raises(
        safety.UnsafeSQLiteRuntimeError
    ):
        safety.require_wal_runtime()

    report = safety.get_runtime_safety_status()

    assert report["wal_runtime_approved"] is False
    assert report["status"] == "BLOCKED"


@pytest.mark.unit
@pytest.mark.parametrize(
    "version,approved",
    [
        ((2, 99, 99), False),
        ((3, 37, 2), False),
        ((3, 44, 6), False),
        ((3, 50, 7), False),
        ((3, 51, 0), False),
        ((3, 51, 1), False),
        ((3, 51, 2), False),
        ((3, 51, 3), True),
        ((3, 51, 4), True),
        ((3, 52, 0), True),
        ((4, 0, 0), True)
    ]
)
def test_runtime_version_boundary(
    monkeypatch, version, approved
):

    # Version policy simulation only.
    # No database is opened.

    monkeypatch.setattr(
        sqlite3,
        "sqlite_version_info",
        version
    )

    assert safety.is_wal_runtime_approved() is approved


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "version",
    [
        (3, 37, 2),
        (3, 50, 7),
        (3, 51, 2)
    ]
)
def test_unapproved_runtime_rejected(
    monkeypatch, version
):

    version_string = ".".join(
        str(value) for value in version
    )

    monkeypatch.setattr(
        sqlite3,
        "sqlite_version_info",
        version
    )

    monkeypatch.setattr(
        sqlite3,
        "sqlite_version",
        version_string
    )

    with pytest.raises(
        safety.UnsafeSQLiteRuntimeError
    ) as caught:

        safety.require_wal_runtime()

    message = str(caught.value)

    assert version_string in message
    assert "minimum required: 3.51.3" in message


@pytest.mark.unit
@pytest.mark.parametrize(
    "version",
    [
        (3, 51, 3),
        (3, 51, 4),
        (3, 52, 0),
        (4, 0, 0)
    ]
)
def test_approved_runtime_policy(
    monkeypatch, version
):

    monkeypatch.setattr(
        sqlite3,
        "sqlite_version_info",
        version
    )

    assert safety.require_wal_runtime() is None


@pytest.mark.unit
@pytest.mark.parametrize(
    "version,approved,status",
    [
        ((3, 37, 2), False, "BLOCKED"),
        ((3, 51, 2), False, "BLOCKED"),
        ((3, 51, 3), True, "VERSION_POLICY_MET"),
        ((3, 52, 0), True, "VERSION_POLICY_MET")
    ]
)
def test_runtime_report_contract(
    monkeypatch, version, approved, status
):

    version_string = ".".join(
        str(value) for value in version
    )

    monkeypatch.setattr(
        sqlite3,
        "sqlite_version_info",
        version
    )

    monkeypatch.setattr(
        sqlite3,
        "sqlite_version",
        version_string
    )

    assert safety.get_runtime_safety_status() == {
        "policy_version": "1.0.0",
        "sqlite_version": version_string,
        "minimum_wal_sqlite_version": "3.51.3",
        "wal_runtime_approved": approved,
        "status": status
    }


@pytest.mark.unit
def test_runtime_report_json_serialization():

    report = safety.get_runtime_safety_status()

    assert json.loads(
        json.dumps(report)
    ) == report


@pytest.mark.unit
def test_runtime_report_without_database(
    monkeypatch
):

    def forbidden(*args, **kwargs):
        raise AssertionError(
            "Runtime reporting must not open SQLite"
        )

    monkeypatch.setattr(
        sqlite3,
        "connect",
        forbidden
    )

    report = safety.get_runtime_safety_status()

    assert "wal_runtime_approved" in report


@pytest.mark.unit
@pytest.mark.parametrize(
    "row,expected",
    [
        ((0,), False),
        ((1,), True)
    ]
)
def test_valid_query_only_state(row, expected):

    connection = FakeConnection(row=row)

    assert safety.is_query_only(
        connection
    ) is expected

    assert connection.statements == [
        "PRAGMA query_only"
    ]


INVALID_QUERY_ROWS = [
    None,
    (),
    (0, 1),
    (-1,),
    (2,),
    (100,),
    ("0",),
    ("1",),
    (False,),
    (True,),
    (0.0,),
    (None,)
]


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "row",
    INVALID_QUERY_ROWS
)
def test_invalid_query_only_state(row):

    connection = FakeConnection(row=row)

    with pytest.raises(
        safety.UnsafeConnectionStateError,
        match="Query-only state is unavailable"
    ):
        safety.is_query_only(connection)


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "row",
    INVALID_QUERY_ROWS
)
def test_invalid_query_state_blocks_maintenance(row):

    connection = FakeConnection(row=row)

    with pytest.raises(
        safety.UnsafeConnectionStateError
    ):
        safety.require_writable_state(connection)

    assert connection.statements == [
        "PRAGMA query_only"
    ]


@pytest.mark.unit
@pytest.mark.parametrize(
    "error_type",
    [
        sqlite3.DatabaseError,
        sqlite3.OperationalError,
        sqlite3.ProgrammingError
    ]
)
@pytest.mark.parametrize(
    "stage",
    ["execute", "fetch"]
)
def test_query_only_database_error_wrapped(
    error_type, stage
):

    original = error_type(
        "Injected state inspection error"
    )

    connection = FakeConnection(
        execute_error=(
            original if stage == "execute" else None
        ),
        fetch_error=(
            original if stage == "fetch" else None
        )
    )

    with pytest.raises(
        safety.UnsafeConnectionStateError,
        match="Unable to inspect query-only state"
    ) as caught:

        safety.is_query_only(connection)

    assert caught.value.__cause__ is original


@pytest.mark.unit
def test_idle_writable_state():

    connection = FakeConnection(
        row=(0,),
        active=False
    )

    assert safety.require_writable_state(
        connection
    ) is None

    assert connection.statements == [
        "PRAGMA query_only"
    ]


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "row",
    [(0,), (1,), None]
)
def test_active_transaction_checked_first(row):

    connection = FakeConnection(
        row=row,
        active=True
    )

    with pytest.raises(
        safety.UnsafeConnectionStateError,
        match="Maintenance requires an idle connection"
    ):
        safety.require_writable_state(connection)

    assert connection.statements == []
    assert connection.in_transaction is True


@pytest.mark.unit
@pytest.mark.security
def test_query_only_blocks_maintenance():

    connection = FakeConnection(row=(1,))

    with pytest.raises(
        safety.UnsafeConnectionStateError,
        match="Maintenance is prohibited in query-only mode"
    ):
        safety.require_writable_state(connection)

    assert connection.statements == [
        "PRAGMA query_only"
    ]


@pytest.mark.integration
def test_real_query_only_transitions(connection):

    assert safety.is_query_only(connection) is False

    connection.execute("PRAGMA query_only=ON")

    assert safety.is_query_only(connection) is True

    with pytest.raises(
        safety.UnsafeConnectionStateError
    ):
        safety.require_writable_state(connection)

    connection.execute("PRAGMA query_only=OFF")

    assert safety.is_query_only(connection) is False

    safety.require_writable_state(connection)


@pytest.mark.integration
@pytest.mark.security
def test_query_only_setting_preserved(connection):

    connection.execute("PRAGMA query_only=ON")

    with pytest.raises(
        safety.UnsafeConnectionStateError
    ):
        safety.require_writable_state(connection)

    assert safety.is_query_only(connection) is True

    with pytest.raises(sqlite3.OperationalError):

        connection.execute(
            "INSERT INTO probe VALUES (1, 'blocked')"
        )

    if connection.in_transaction:
        connection.rollback()

    connection.execute("PRAGMA query_only=OFF")

    assert connection.execute(
        "SELECT COUNT(*) FROM probe"
    ).fetchone()[0] == 0


@pytest.mark.integration
@pytest.mark.security
@pytest.mark.parametrize(
    "mode",
    ["DEFERRED", "IMMEDIATE", "EXCLUSIVE"]
)
def test_active_transaction_guard(connection, mode):

    connection.execute("BEGIN " + mode)

    connection.execute(
        "INSERT INTO probe VALUES (1, 'pending')"
    )

    statements = []

    connection.set_trace_callback(
        statements.append
    )

    try:

        with pytest.raises(
            safety.UnsafeConnectionStateError
        ):
            safety.require_writable_state(connection)

    finally:
        connection.set_trace_callback(None)

    assert statements == []
    assert connection.in_transaction

    assert connection.execute(
        "SELECT value FROM probe"
    ).fetchone()[0] == "pending"

    connection.rollback()

    assert connection.execute(
        "SELECT COUNT(*) FROM probe"
    ).fetchone()[0] == 0


@pytest.mark.integration
def test_read_transaction_ownership(connection):

    with read_transaction(connection):

        with pytest.raises(
            safety.UnsafeConnectionStateError
        ):
            safety.require_writable_state(connection)

        assert connection.in_transaction

    assert not connection.in_transaction


@pytest.mark.integration
def test_write_transaction_commit(connection):

    with write_transaction(connection):

        connection.execute(
            "INSERT INTO probe VALUES (1, 'committed')"
        )

        with pytest.raises(
            safety.UnsafeConnectionStateError
        ):
            safety.require_writable_state(connection)

        assert connection.in_transaction

    assert connection.execute(
        "SELECT value FROM probe"
    ).fetchone()[0] == "committed"


@pytest.mark.integration
def test_write_transaction_rollback(connection):

    with pytest.raises(
        safety.UnsafeConnectionStateError
    ):

        with write_transaction(connection):

            connection.execute(
                "INSERT INTO probe VALUES (1, 'pending')"
            )

            safety.require_writable_state(connection)

    assert not connection.in_transaction

    assert connection.execute(
        "SELECT COUNT(*) FROM probe"
    ).fetchone()[0] == 0


@pytest.mark.integration
def test_query_inspection_preserves_transaction(
    connection
):

    connection.execute(
        "INSERT INTO probe VALUES (1, 'pending')"
    )

    assert safety.is_query_only(connection) is False
    assert connection.in_transaction

    connection.rollback()

    assert connection.execute(
        "SELECT COUNT(*) FROM probe"
    ).fetchone()[0] == 0


@pytest.mark.integration
def test_independent_query_only_settings(
    database_path
):

    with closing(db(database_path)) as first:

        with closing(db(database_path)) as second:

            first.execute("PRAGMA query_only=ON")

            assert safety.is_query_only(first) is True
            assert safety.is_query_only(second) is False

            with pytest.raises(
                safety.UnsafeConnectionStateError
            ):
                safety.require_writable_state(first)

            safety.require_writable_state(second)


@pytest.mark.integration
def test_read_only_uri_is_not_query_only(
    database_path
):

    # Documents the scope of the state guard.
    # It does not establish filesystem write permission.

    with db(database_path) as connection:

        connection.execute(
            "CREATE TABLE probe (id INTEGER)"
        )

    uri = database_path.resolve().as_uri() + "?mode=ro"

    with closing(
        sqlite3.connect(uri, uri=True)
    ) as connection:

        assert safety.is_query_only(connection) is False

        safety.require_writable_state(connection)

        with pytest.raises(sqlite3.OperationalError):

            connection.execute(
                "INSERT INTO probe VALUES (1)"
            )


@pytest.mark.integration
def test_closed_connection_error_wrapped(
    database_path
):

    connection = db(database_path)
    connection.close()

    with pytest.raises(
        safety.UnsafeConnectionStateError
    ) as caught:

        safety.is_query_only(connection)

    assert isinstance(
        caught.value.__cause__,
        sqlite3.ProgrammingError
    )


@pytest.mark.integration
def test_safety_inspection_read_only_sql(connection):

    statements = []

    connection.set_trace_callback(
        statements.append
    )

    try:

        safety.is_query_only(connection)
        safety.require_writable_state(connection)

    finally:
        connection.set_trace_callback(None)

    assert statements == [
        "PRAGMA query_only",
        "PRAGMA query_only"
    ]


@pytest.mark.integration
def test_safety_inspection_preserves_database(
    connection, database_path
):

    before = hashlib.sha256(
        database_path.read_bytes()
    ).hexdigest()

    safety.is_query_only(connection)
    safety.require_writable_state(connection)
    safety.get_runtime_safety_status()

    assert hashlib.sha256(
        database_path.read_bytes()
    ).hexdigest() == before

    assert not connection.in_transaction


@pytest.mark.integration
def test_safety_preserves_connection_ownership(
    connection
):

    safety.require_writable_state(connection)

    connection.execute(
        "INSERT INTO probe VALUES (1, 'usable')"
    )

    connection.commit()

    assert connection.execute(
        "SELECT value FROM probe"
    ).fetchone()[0] == "usable"


@pytest.mark.integration
def test_safety_preserves_database_integrity(
    connection
):

    safety.require_writable_state(connection)

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    assert connection.execute(
        "PRAGMA journal_mode"
    ).fetchone()[0] == "delete"


@pytest.mark.integration
def test_runtime_safety_file_handle_release(
    database_path
):

    with db(database_path) as connection:

        connection.execute(
            "CREATE TABLE probe (id INTEGER)"
        )

    with db(database_path) as connection:

        safety.require_writable_state(connection)

    renamed = database_path.with_suffix(
        ".renamed"
    )

    database_path.rename(renamed)
    renamed.rename(database_path)

    assert not any(
        Path(str(database_path) + suffix).exists()
        for suffix in (
            "-wal", "-shm", "-journal"
        )
    )
