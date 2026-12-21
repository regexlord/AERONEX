"""Regression tests for observational database diagnostics."""

import hashlib
import itertools
import json
from backend.database.provider import sqlite3

from contextlib import closing
from pathlib import Path

import pytest

from backend.database.db import db
from backend.database import diagnostics, runtime_safety
from backend.database.transactions import (
    read_transaction,
    write_transaction
)


@pytest.fixture
def database_path(tmp_path):
    return tmp_path / "diagnostics_test.db"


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

    def __init__(self, row=None, rows=None):
        self.row = row
        self.rows = rows or []

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class FakeConnection:
    """Synthetic diagnostic responses without real SQLite SQL."""

    def __init__(
        self,
        databases=None,
        page_size=4096,
        page_count=10,
        freelist_count=2,
        overrides=None
    ):

        self.databases = (
            [(0, "main", "synthetic.db")]
            if databases is None
            else databases
        )

        self.values = {
            "PRAGMA main.page_size": (page_size,),
            "PRAGMA main.page_count": (page_count,),
            "PRAGMA main.freelist_count": (freelist_count,)
        }

        self.values.update(overrides or {})
        self.statements = []

    def execute(self, sql):

        self.statements.append(sql)

        if sql == "PRAGMA database_list":
            return FakeCursor(rows=self.databases)

        if sql in self.values:
            return FakeCursor(row=self.values[sql])

        raise AssertionError(
            "Unexpected diagnostic SQL: " + sql
        )


@pytest.mark.integration
def test_database_path(connection, database_path):

    assert diagnostics.get_database_path(
        connection
    ).resolve() == database_path.resolve()


@pytest.mark.integration
def test_memory_database_path():

    with closing(db(":memory:")) as connection:

        assert diagnostics.get_database_path(
            connection
        ) is None


@pytest.mark.unit
def test_missing_main_database():

    connection = FakeConnection(
        databases=[(1, "temp", "")]
    )

    with pytest.raises(
        diagnostics.DiagnosticsError,
        match="Main database is unavailable"
    ):
        diagnostics.get_database_path(connection)


@pytest.mark.unit
def test_empty_database_inventory():

    connection = FakeConnection(databases=[])

    with pytest.raises(
        diagnostics.DiagnosticsError
    ):
        diagnostics.get_database_path(connection)


@pytest.mark.unit
def test_main_database_selected_correctly():

    connection = FakeConnection(
        databases=[
            (1, "temp", ""),
            (2, "attached", "other.db"),
            (0, "main", "primary.db")
        ]
    )

    assert diagnostics.get_database_path(
        connection
    ) == Path("primary.db")


@pytest.mark.unit
@pytest.mark.parametrize(
    "size",
    [0, 1, 4096, 65536]
)
def test_existing_file_status(tmp_path, size):

    path = tmp_path / "sample.bin"

    path.write_bytes(b"x" * size)

    assert diagnostics._get_file_status(path) == {
        "exists": True,
        "size_bytes": size
    }


@pytest.mark.unit
def test_missing_file_status(tmp_path):

    path = tmp_path / "missing.bin"

    assert diagnostics._get_file_status(path) == {
        "exists": False,
        "size_bytes": 0
    }

    assert not path.exists()


@pytest.mark.unit
@pytest.mark.parametrize(
    "error_type",
    [PermissionError, OSError]
)
def test_storage_error_wrapped(
    monkeypatch, tmp_path, error_type
):

    class InaccessiblePath:

        def stat(self):
            raise error_type("Injected storage error")

    with pytest.raises(
        diagnostics.DiagnosticsError,
        match="Unable to inspect database storage"
    ) as caught:

        diagnostics._get_file_status(
            InaccessiblePath()
        )

    assert isinstance(
        caught.value.__cause__,
        error_type
    )


@pytest.mark.integration
def test_memory_storage_inventory():

    with closing(db(":memory:")) as connection:

        assert diagnostics.get_storage_status(
            connection
        ) == {
            "file_backed": False,
            "database": None,
            "wal": None,
            "shm": None,
            "journal": None,
            "total_size_bytes": None
        }


@pytest.mark.integration
def test_file_storage_inventory(
    connection, database_path
):

    result = diagnostics.get_storage_status(
        connection
    )

    assert result["file_backed"] is True

    assert result["database"] == {
        "exists": True,
        "size_bytes": database_path.stat().st_size
    }

    for name in ("wal", "shm", "journal"):

        assert result[name] == {
            "exists": False,
            "size_bytes": 0
        }

    assert result["total_size_bytes"] == (
        database_path.stat().st_size
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "sizes",
    [
        (4096, 0, 0, 0),
        (4096, 8192, 32768, 0),
        (8192, 0, 0, 4096),
        (4096, 8192, 32768, 4096)
    ]
)
def test_synthetic_sidecar_accounting(
    tmp_path, sizes
):

    # These are ordinary synthetic files.
    # No real SQLite database is opened.

    path = tmp_path / "synthetic.db"

    paths = {
        "database": path,
        "wal": Path(str(path) + "-wal"),
        "shm": Path(str(path) + "-shm"),
        "journal": Path(str(path) + "-journal")
    }

    for file_path, size in zip(
        paths.values(), sizes
    ):

        if size:
            file_path.write_bytes(b"x" * size)

    connection = FakeConnection(
        databases=[(0, "main", str(path))]
    )

    result = diagnostics.get_storage_status(
        connection
    )

    assert result["file_backed"] is True

    for name, size in zip(paths, sizes):

        assert result[name]["size_bytes"] == size

        assert result[name]["exists"] is bool(size)

    assert result["total_size_bytes"] == sum(sizes)


@pytest.mark.unit
def test_zero_length_sidecar_detected(tmp_path):

    path = tmp_path / "synthetic.db"

    path.write_bytes(b"x" * 4096)

    wal_path = Path(str(path) + "-wal")

    wal_path.touch()

    connection = FakeConnection(
        databases=[(0, "main", str(path))]
    )

    result = diagnostics.get_storage_status(
        connection
    )

    assert result["wal"] == {
        "exists": True,
        "size_bytes": 0
    }

    assert result["total_size_bytes"] == 4096


@pytest.mark.unit
@pytest.mark.parametrize(
    "page_size,page_count,free_pages",
    [
        (4096, 10, 2),
        (4096, 10, 0),
        (4096, 10, 10),
        (4096, 0, 0),
        (8192, 100, 25),
        (65536, 500, 100)
    ]
)
def test_page_statistics(
    page_size, page_count, free_pages
):

    connection = FakeConnection(
        page_size=page_size,
        page_count=page_count,
        freelist_count=free_pages
    )

    result = diagnostics.get_page_status(
        connection
    )

    assert result == {
        "page_size": page_size,
        "page_count": page_count,
        "freelist_count": free_pages,
        "used_pages": page_count - free_pages,
        "logical_size_bytes": page_size * page_count,
        "free_page_bytes": page_size * free_pages,
        "free_page_ratio": (
            free_pages / page_count
            if page_count else 0.0
        )
    }


@pytest.mark.unit
@pytest.mark.parametrize(
    "name",
    [
        "page_size",
        "page_count",
        "freelist_count"
    ]
)
@pytest.mark.parametrize(
    "row",
    [None, (-1,), ("10",), (True,), (1.5,)]
)
def test_invalid_page_statistic(name, row):

    connection = FakeConnection(
        overrides={
            "PRAGMA main." + name: row
        }
    )

    with pytest.raises(
        diagnostics.DiagnosticsError,
        match="Invalid page statistic"
    ):
        diagnostics.get_page_status(connection)


@pytest.mark.unit
@pytest.mark.parametrize(
    "page_size,page_count,free_pages",
    [
        (0, 10, 0),
        (4096, 10, 11),
        (4096, 0, 1)
    ]
)
def test_inconsistent_page_statistics(
    page_size, page_count, free_pages
):

    connection = FakeConnection(
        page_size=page_size,
        page_count=page_count,
        freelist_count=free_pages
    )

    with pytest.raises(
        diagnostics.DiagnosticsError,
        match="Inconsistent page statistics"
    ):
        diagnostics.get_page_status(connection)


@pytest.mark.integration
def test_real_page_statistics(connection):

    result = diagnostics.get_page_status(
        connection
    )

    for name in (
        "page_size",
        "page_count",
        "freelist_count"
    ):

        assert result[name] == connection.execute(
            "PRAGMA main." + name
        ).fetchone()[0]

    assert result["used_pages"] >= 0

    assert 0 <= result["free_page_ratio"] <= 1


@pytest.mark.integration
def test_page_statistics_after_insert_delete(
    connection
):

    before = diagnostics.get_page_status(
        connection
    )

    connection.executemany(
        "INSERT INTO probe(value) VALUES (?)",
        [("x" * 8192,) for _ in range(32)]
    )

    connection.commit()

    expanded = diagnostics.get_page_status(
        connection
    )

    assert expanded["page_count"] > before["page_count"]

    connection.execute("DELETE FROM probe")
    connection.commit()

    deleted = diagnostics.get_page_status(
        connection
    )

    assert deleted["freelist_count"] > 0

    assert deleted["used_pages"] < expanded["used_pages"]


@pytest.mark.unit
def test_runtime_status_inventory():

    result = diagnostics.get_runtime_status()

    assert result["sqlite_version"] == (
        sqlite3.sqlite_version
    )

    assert result["sqlite_version_info"] == (
        list(sqlite3.sqlite_version_info)
    )

    assert result["sqlite_threadsafety"] == (
        sqlite3.threadsafety
    )

    assert result["checkpoint_runtime_approved"] == (
        runtime_safety.is_wal_runtime_approved()
    )

    assert result["runtime_safety"] == (
        runtime_safety.get_runtime_safety_status()
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "version,approved",
    [
        ((3, 37, 2), False),
        ((3, 51, 2), False),
        ((3, 51, 3), True),
        ((3, 52, 0), True)
    ]
)
def test_runtime_policy_consistency(
    monkeypatch, version, approved
):

    monkeypatch.setattr(
        runtime_safety,
        "get_sqlite_runtime_version",
        lambda: version
    )

    result = diagnostics.get_runtime_status()

    assert result["checkpoint_runtime_approved"] is approved

    assert result["runtime_safety"][
        "wal_runtime_approved"
    ] is approved


@pytest.mark.unit
@pytest.mark.parametrize(
    "enabled,active,query_only,approved",
    list(
        itertools.product(
            [False, True],
            repeat=4
        )
    )
)
def test_checkpoint_precondition_matrix(
    monkeypatch,
    enabled,
    active,
    query_only,
    approved
):

    # Pure simulation: no SQLite SQL is executed.

    monkeypatch.setattr(
        diagnostics,
        "get_wal_status",
        lambda connection: {
            "enabled": enabled,
            "in_transaction": active
        }
    )

    monkeypatch.setattr(
        runtime_safety,
        "is_query_only",
        lambda connection: query_only
    )

    monkeypatch.setattr(
        runtime_safety,
        "is_wal_runtime_approved",
        lambda: approved
    )

    result = diagnostics.get_journal_diagnostics(
        object()
    )

    expected = (
        enabled
        and not active
        and not query_only
        and approved
    )

    assert result["checkpoint_preconditions_met"] is expected

    assert result["query_only"] is query_only

    assert result["checkpoint_runtime_approved"] is approved


@pytest.mark.unit
def test_query_only_inspection_error_wrapped(
    monkeypatch
):

    monkeypatch.setattr(
        diagnostics,
        "get_wal_status",
        lambda connection: {}
    )

    def fail(connection):
        raise runtime_safety.UnsafeConnectionStateError(
            "Injected state inspection failure"
        )

    monkeypatch.setattr(
        runtime_safety,
        "is_query_only",
        fail
    )

    with pytest.raises(
        diagnostics.DiagnosticsError,
        match="Injected state inspection failure"
    ) as caught:

        diagnostics.get_journal_diagnostics(
            object()
        )

    assert isinstance(
        caught.value.__cause__,
        runtime_safety.UnsafeConnectionStateError
    )


@pytest.mark.integration
def test_delete_journal_diagnostics(connection):

    result = diagnostics.get_journal_diagnostics(
        connection
    )

    assert result["journal_mode"] == "delete"
    assert result["enabled"] is False
    assert result["query_only"] is False
    assert result["in_transaction"] is False

    assert result[
        "checkpoint_preconditions_met"
    ] is False


@pytest.mark.integration
def test_query_only_diagnostics(connection):

    connection.execute("PRAGMA query_only=ON")

    result = diagnostics.get_database_diagnostics(
        connection
    )

    assert result["journal"]["query_only"] is True

    assert result["journal"][
        "checkpoint_preconditions_met"
    ] is False

    assert runtime_safety.is_query_only(
        connection
    ) is True

    connection.execute("PRAGMA query_only=OFF")


@pytest.mark.integration
def test_complete_diagnostics_inventory(
    connection
):

    result = diagnostics.get_database_diagnostics(
        connection
    )

    assert set(result) == {
        "runtime",
        "configuration",
        "journal",
        "storage",
        "pages"
    }

    assert result["configuration"][
        "foreign_keys"
    ] == 1

    assert result["configuration"][
        "recursive_triggers"
    ] == 1

    assert result["journal"][
        "journal_mode"
    ] == "delete"

    assert result["storage"][
        "file_backed"
    ] is True


@pytest.mark.integration
def test_diagnostics_json_serialization(
    connection
):

    result = diagnostics.get_database_diagnostics(
        connection
    )

    assert json.loads(
        json.dumps(result)
    ) == result


@pytest.mark.integration
@pytest.mark.security
def test_diagnostics_executes_only_read_pragmas(
    connection
):

    statements = []

    connection.set_trace_callback(
        statements.append
    )

    try:

        diagnostics.get_database_diagnostics(
            connection
        )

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
def test_diagnostics_preserves_physical_database(
    connection, database_path
):

    before = hashlib.sha256(
        database_path.read_bytes()
    ).hexdigest()

    diagnostics.get_database_diagnostics(
        connection
    )

    assert hashlib.sha256(
        database_path.read_bytes()
    ).hexdigest() == before

    assert not connection.in_transaction


@pytest.mark.integration
def test_diagnostics_read_transaction(
    connection
):

    with read_transaction(connection):

        result = diagnostics.get_database_diagnostics(
            connection
        )

        assert result["journal"][
            "in_transaction"
        ] is True

        assert connection.in_transaction

    assert not connection.in_transaction


@pytest.mark.integration
def test_diagnostics_preserves_write_commit(
    connection
):

    with write_transaction(connection):

        connection.execute(
            "INSERT INTO probe VALUES (1, 'committed')"
        )

        result = diagnostics.get_database_diagnostics(
            connection
        )

        assert result["journal"][
            "in_transaction"
        ] is True

        assert connection.in_transaction

    assert connection.execute(
        "SELECT value FROM probe"
    ).fetchone()[0] == "committed"


@pytest.mark.integration
def test_diagnostics_preserves_write_rollback(
    connection
):

    with pytest.raises(RuntimeError):

        with write_transaction(connection):

            connection.execute(
                "INSERT INTO probe VALUES (1, 'pending')"
            )

            diagnostics.get_database_diagnostics(
                connection
            )

            raise RuntimeError("Injected rollback")

    assert not connection.in_transaction

    assert connection.execute(
        "SELECT COUNT(*) FROM probe"
    ).fetchone()[0] == 0


@pytest.mark.integration
def test_read_only_database_diagnostics(
    database_path
):

    with db(database_path) as connection:

        connection.execute(
            "CREATE TABLE probe (id INTEGER)"
        )

    uri = database_path.resolve().as_uri() + "?mode=ro"

    with closing(
        sqlite3.connect(uri, uri=True)
    ) as connection:

        result = diagnostics.get_database_diagnostics(
            connection
        )

        assert result["storage"][
            "file_backed"
        ] is True

        assert result["journal"][
            "journal_mode"
        ] == "delete"

        assert connection.execute(
            "SELECT COUNT(*) FROM probe"
        ).fetchone()[0] == 0


@pytest.mark.integration
def test_repeated_diagnostics_consistency(
    connection
):

    first = diagnostics.get_database_diagnostics(
        connection
    )

    second = diagnostics.get_database_diagnostics(
        connection
    )

    assert first == second


@pytest.mark.integration
def test_diagnostics_preserves_database_integrity(
    connection
):

    diagnostics.get_database_diagnostics(
        connection
    )

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.integration
def test_diagnostics_connection_ownership(
    connection
):

    diagnostics.get_database_diagnostics(
        connection
    )

    connection.execute(
        "INSERT INTO probe VALUES (1, 'usable')"
    )

    connection.commit()

    assert connection.execute(
        "SELECT value FROM probe"
    ).fetchone()[0] == "usable"


@pytest.mark.integration
def test_diagnostics_file_handle_release(
    database_path
):

    with db(database_path) as connection:

        connection.execute(
            "CREATE TABLE probe (id INTEGER)"
        )

    with db(database_path) as connection:

        diagnostics.get_database_diagnostics(
            connection
        )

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
