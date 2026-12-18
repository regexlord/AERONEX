"""Regression tests for explicit SQLite WAL management."""

import hashlib
import json
from backend.database.provider import sqlite3

from contextlib import closing

import pytest

from backend.database.db import db
from backend.database import wal, runtime_safety


@pytest.fixture
def database_path(tmp_path):
    return tmp_path / "wal_test.db"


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


@pytest.fixture
def unsafe_runtime(monkeypatch):

    monkeypatch.setattr(
        runtime_safety,
        "get_sqlite_runtime_version",
        lambda: (3, 37, 2)
    )


@pytest.fixture
def approved_simulated_runtime(monkeypatch):

    monkeypatch.setattr(
        runtime_safety,
        "get_sqlite_runtime_version",
        lambda: (3, 51, 3)
    )


class FakeCursor:

    def __init__(self, row=None, rows=None):
        self.row = row
        self.rows = rows or []

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class FakeConnection:
    """Simulated connection; never executes actual SQLite SQL."""

    def __init__(
        self,
        mode="delete",
        active=False,
        query_only=0,
        databases=None,
        overrides=None,
        fail_sql=None
    ):

        self.mode = mode
        self.in_transaction = active
        self.query_only = query_only

        self.databases = (
            [(0, "main", "synthetic.db")]
            if databases is None
            else databases
        )

        self.overrides = overrides or {}
        self.fail_sql = fail_sql
        self.statements = []

    def execute(self, sql):

        self.statements.append(sql)

        if sql == self.fail_sql:
            raise sqlite3.OperationalError(
                "Injected WAL operation failure"
            )

        if sql in self.overrides:
            return FakeCursor(
                row=self.overrides[sql]
            )

        if sql == "PRAGMA database_list":
            return FakeCursor(
                rows=self.databases
            )

        if sql == "PRAGMA query_only":
            return FakeCursor(
                row=(self.query_only,)
            )

        if sql == "PRAGMA main.journal_mode":
            return FakeCursor(
                row=(self.mode,)
            )

        if sql.startswith(
            "PRAGMA main.journal_mode="
        ):

            self.mode = (
                sql.split("=", 1)[1].lower()
            )

            return FakeCursor(
                row=(self.mode,)
            )

        raise AssertionError(
            "Unexpected SQL: " + sql
        )


@pytest.mark.integration
def test_default_delete_mode(connection):

    assert wal.get_journal_mode(
        connection
    ) == "delete"


@pytest.mark.unit
@pytest.mark.parametrize(
    "reported,expected",
    [
        ("DELETE", "delete"),
        ("WAL", "wal"),
        ("Memory", "memory"),
        ("TRUNCATE", "truncate"),
    ]
)
def test_journal_mode_normalization(
    reported, expected
):

    connection = FakeConnection(mode=reported)

    assert wal.get_journal_mode(
        connection
    ) == expected


@pytest.mark.unit
def test_missing_journal_mode_rejected():

    connection = FakeConnection(
        overrides={
            "PRAGMA main.journal_mode": None
        }
    )

    with pytest.raises(
        wal.WALConfigurationError,
        match="Journal mode is unavailable"
    ):
        wal.get_journal_mode(connection)


@pytest.mark.unit
@pytest.mark.parametrize(
    "mode",
    [
        None,
        "",
        "wal",
        "delete",
        "TRUNCATE",
        "OFF",
        "WAL; DROP TABLE probe"
    ]
)
def test_unsupported_journal_mode_rejected(mode):

    connection = FakeConnection()

    with pytest.raises(
        wal.WALConfigurationError,
        match="Unsupported journal mode"
    ):
        wal._set_journal_mode(
            connection, mode
        )

    assert connection.statements == []


@pytest.mark.integration
@pytest.mark.security
def test_unsafe_runtime_blocks_wal(
    connection,
    database_path,
    unsafe_runtime
):

    before = hashlib.sha256(
        database_path.read_bytes()
    ).hexdigest()

    statements = []

    connection.set_trace_callback(
        statements.append
    )

    try:

        with pytest.raises(
            wal.WALConfigurationError
        ) as caught:

            wal.enable_wal(connection)

    finally:
        connection.set_trace_callback(None)

    assert isinstance(
        caught.value.__cause__,
        runtime_safety.UnsafeSQLiteRuntimeError
    )

    assert not any(
        "JOURNAL_MODE=" in sql.upper()
        for sql in statements
    )

    assert wal.get_journal_mode(
        connection
    ) == "delete"

    assert hashlib.sha256(
        database_path.read_bytes()
    ).hexdigest() == before

    assert not connection.in_transaction


@pytest.mark.unit
@pytest.mark.security
def test_existing_wal_cannot_bypass_runtime_gate(
    unsafe_runtime
):

    connection = FakeConnection(mode="wal")

    with pytest.raises(
        wal.WALConfigurationError
    ):
        wal.enable_wal(connection)

    assert not any(
        "journal_mode=" in sql
        for sql in connection.statements
    )


@pytest.mark.integration
def test_delete_recovery_on_unsafe_runtime(
    connection,
    unsafe_runtime
):

    assert wal.disable_wal(
        connection
    ) == "delete"

    assert connection.execute(
        "SELECT 1"
    ).fetchone()[0] == 1


@pytest.mark.unit
def test_simulated_wal_to_delete_recovery(
    unsafe_runtime
):

    connection = FakeConnection(mode="wal")

    assert wal.disable_wal(
        connection
    ) == "delete"

    assert connection.mode == "delete"

    assert (
        "PRAGMA main.journal_mode=DELETE"
        in connection.statements
    )


@pytest.mark.unit
def test_simulated_wal_activation(
    approved_simulated_runtime
):

    connection = FakeConnection()

    assert wal.enable_wal(
        connection
    ) == "wal"

    assert connection.mode == "wal"

    assert (
        "PRAGMA main.journal_mode=WAL"
        in connection.statements
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "mode,operation",
    [
        ("wal", wal.enable_wal),
        ("delete", wal.disable_wal)
    ]
)
def test_simulated_idempotent_journal_change(
    mode,
    operation,
    approved_simulated_runtime
):

    connection = FakeConnection(mode=mode)

    assert operation(connection) == mode

    assert not any(
        "journal_mode=" in sql
        for sql in connection.statements
    )


@pytest.mark.integration
@pytest.mark.security
@pytest.mark.parametrize(
    "operation",
    [wal.enable_wal, wal.disable_wal]
)
@pytest.mark.parametrize(
    "mode",
    ["DEFERRED", "IMMEDIATE", "EXCLUSIVE"]
)
def test_active_transaction_blocks_journal_change(
    connection,
    operation,
    mode
):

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
            wal.WALConfigurationError,
            match="active transaction"
        ):
            operation(connection)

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
@pytest.mark.parametrize(
    "operation",
    [wal.enable_wal, wal.disable_wal]
)
def test_rejected_change_preserves_commit(
    connection,
    operation
):

    connection.execute(
        "INSERT INTO probe VALUES (1, 'committed')"
    )

    with pytest.raises(
        wal.WALConfigurationError
    ):
        operation(connection)

    connection.commit()

    assert not connection.in_transaction

    assert connection.execute(
        "SELECT value FROM probe"
    ).fetchone()[0] == "committed"


@pytest.mark.integration
@pytest.mark.security
@pytest.mark.parametrize(
    "operation",
    [wal.enable_wal, wal.disable_wal]
)
def test_query_only_blocks_journal_change(
    connection,
    operation
):

    connection.execute(
        "PRAGMA query_only=ON"
    )

    statements = []

    connection.set_trace_callback(
        statements.append
    )

    try:

        with pytest.raises(
            wal.WALConfigurationError,
            match="query-only"
        ) as caught:

            operation(connection)

    finally:
        connection.set_trace_callback(None)

    assert isinstance(
        caught.value.__cause__,
        runtime_safety.UnsafeConnectionStateError
    )

    assert not any(
        "JOURNAL_MODE=" in sql.upper()
        for sql in statements
    )

    assert runtime_safety.is_query_only(
        connection
    )

    connection.execute(
        "PRAGMA query_only=OFF"
    )


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "row",
    [None, (), (2,), ("0",), (False,)]
)
def test_invalid_query_only_state_blocks_wal(
    row,
    approved_simulated_runtime
):

    connection = FakeConnection(
        overrides={
            "PRAGMA query_only": row
        }
    )

    with pytest.raises(
        wal.WALConfigurationError
    ):
        wal.enable_wal(connection)

    assert not any(
        "journal_mode=" in sql
        for sql in connection.statements
    )


@pytest.mark.integration
@pytest.mark.parametrize(
    "operation",
    [wal.enable_wal, wal.disable_wal]
)
def test_memory_database_rejected(operation):

    with closing(db(":memory:")) as connection:

        with pytest.raises(
            wal.WALConfigurationError,
            match="file-backed"
        ):
            operation(connection)

        assert wal.get_journal_mode(
            connection
        ) == "memory"


@pytest.mark.unit
def test_missing_main_database_rejected():

    connection = FakeConnection(
        databases=[
            (1, "temp", "temporary.db")
        ]
    )

    with pytest.raises(
        wal.WALConfigurationError,
        match="Main database is unavailable"
    ):
        wal.enable_wal(connection)


@pytest.mark.unit
def test_empty_database_inventory_rejected():

    connection = FakeConnection(
        databases=[]
    )

    with pytest.raises(
        wal.WALConfigurationError,
        match="Main database is unavailable"
    ):
        wal.disable_wal(connection)


@pytest.mark.unit
def test_main_database_found_after_other_entries(
    approved_simulated_runtime
):

    connection = FakeConnection(
        databases=[
            (1, "temp", ""),
            (2, "attached", "attached.db"),
            (0, "main", "synthetic.db")
        ]
    )

    assert wal.enable_wal(
        connection
    ) == "wal"


@pytest.mark.unit
@pytest.mark.parametrize(
    "initial,operation,sql",
    [
        (
            "delete",
            wal.enable_wal,
            "PRAGMA main.journal_mode=WAL"
        ),
        (
            "wal",
            wal.disable_wal,
            "PRAGMA main.journal_mode=DELETE"
        )
    ]
)
def test_journal_change_sql_error_wrapped(
    initial,
    operation,
    sql,
    approved_simulated_runtime
):

    connection = FakeConnection(
        mode=initial,
        fail_sql=sql
    )

    with pytest.raises(
        wal.WALConfigurationError,
        match="Journal mode change failed"
    ) as caught:

        operation(connection)

    assert isinstance(
        caught.value.__cause__,
        sqlite3.OperationalError
    )

    assert connection.mode == initial


@pytest.mark.unit
@pytest.mark.parametrize(
    "row",
    [
        None,
        ("delete",),
        ("memory",),
        ("truncate",)
    ]
)
def test_unexpected_wal_result_rejected(
    row,
    approved_simulated_runtime
):

    connection = FakeConnection(
        overrides={
            "PRAGMA main.journal_mode=WAL": row
        }
    )

    with pytest.raises(
        wal.WALConfigurationError,
        match="Expected wal"
    ):
        wal.enable_wal(connection)


@pytest.mark.unit
@pytest.mark.parametrize(
    "row",
    [None, ("wal",), ("memory",)]
)
def test_unexpected_delete_result_rejected(
    row,
    unsafe_runtime
):

    connection = FakeConnection(
        mode="wal",
        overrides={
            "PRAGMA main.journal_mode=DELETE": row
        }
    )

    with pytest.raises(
        wal.WALConfigurationError,
        match="Expected delete"
    ):
        wal.disable_wal(connection)


@pytest.mark.integration
def test_require_wal_rejects_delete(connection):

    with pytest.raises(
        wal.WALConfigurationError,
        match="current mode: delete"
    ):
        wal.require_wal(connection)


@pytest.mark.unit
def test_require_wal_is_observational():

    connection = FakeConnection(mode="wal")

    assert wal.require_wal(
        connection
    ) == "wal"

    assert connection.statements == [
        "PRAGMA main.journal_mode"
    ]


@pytest.mark.integration
def test_wal_status_complete_inventory(
    connection
):

    status = wal.get_wal_status(connection)

    assert status == {
        "enabled": False,
        "journal_mode": "delete",
        "synchronous": 2,
        "busy_timeout": 15000,
        "foreign_keys": 1,
        "recursive_triggers": 1,
        "wal_autocheckpoint": 1000,
        "journal_size_limit": 67108864,
        "page_size": connection.execute(
            "PRAGMA page_size"
        ).fetchone()[0],
        "in_transaction": False
    }


@pytest.mark.integration
def test_wal_status_json_serialization(
    connection
):

    status = wal.get_wal_status(connection)

    assert json.loads(
        json.dumps(status)
    ) == status


@pytest.mark.integration
def test_wal_status_does_not_checkpoint(
    connection
):

    statements = []

    connection.set_trace_callback(
        statements.append
    )

    try:
        wal.get_wal_status(connection)
    finally:
        connection.set_trace_callback(None)

    assert statements

    assert all(
        sql.upper().startswith("PRAGMA ")
        and "=" not in sql
        and "WAL_CHECKPOINT" not in sql.upper()
        for sql in statements
    )


@pytest.mark.integration
def test_wal_status_preserves_active_transaction(
    connection
):

    connection.execute(
        "INSERT INTO probe VALUES (1, 'pending')"
    )

    status = wal.get_wal_status(connection)

    assert status["in_transaction"]
    assert connection.in_transaction

    connection.rollback()

    assert connection.execute(
        "SELECT COUNT(*) FROM probe"
    ).fetchone()[0] == 0


@pytest.mark.integration
def test_delete_mode_persists_after_reconnect(
    database_path
):

    with db(database_path) as connection:

        connection.execute(
            "CREATE TABLE probe (id INTEGER)"
        )

        connection.execute(
            "INSERT INTO probe VALUES (1)"
        )

    with db(database_path) as connection:

        assert wal.disable_wal(
            connection
        ) == "delete"

        assert connection.execute(
            "SELECT COUNT(*) FROM probe"
        ).fetchone()[0] == 1

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []


@pytest.mark.integration
def test_journal_operations_release_file_handle(
    database_path,
    unsafe_runtime
):

    with db(database_path) as connection:

        connection.execute(
            "CREATE TABLE probe (id INTEGER)"
        )

    with db(database_path) as connection:

        with pytest.raises(
            wal.WALConfigurationError
        ):
            wal.enable_wal(connection)

        assert wal.disable_wal(
            connection
        ) == "delete"

    renamed = database_path.with_suffix(
        ".renamed"
    )

    database_path.rename(renamed)
    renamed.rename(database_path)

    assert not any(
        database_path.with_name(
            database_path.name + suffix
        ).exists()
        for suffix in (
            "-wal", "-shm", "-journal"
        )
    )
