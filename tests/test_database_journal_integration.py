"""Cross-module SQLite journal integration regression tests."""

import hashlib
import json
from backend.database.provider import sqlite3

from contextlib import closing
from pathlib import Path

import pytest

from backend.database.db import db
from backend.database import (
    configuration,
    wal,
    checkpoint,
    diagnostics,
    runtime_safety
)
from backend.database.transactions import (
    read_transaction,
    write_transaction
)


MODES = [
    "PASSIVE",
    "FULL",
    "RESTART",
    "TRUNCATE"
]

ACTUAL_WAL_APPROVED = (
    runtime_safety.is_wal_runtime_approved()
)

requires_real_wal = pytest.mark.skipif(
    not ACTUAL_WAL_APPROVED,
    reason=(
        "Actual SQLite runtime does not satisfy "
        "AERONEX WAL safety policy"
    )
)


@pytest.fixture
def database_path(tmp_path):
    return tmp_path / "journal_integration.db"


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
def simulated_approved_runtime(monkeypatch):

    monkeypatch.setattr(
        runtime_safety,
        "get_sqlite_runtime_version",
        lambda: (3, 51, 3)
    )


def digest(path):

    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def assert_integrity(connection):

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


def assert_no_maintenance_sql(statements):

    assert not any(
        "WAL_CHECKPOINT" in sql.upper()
        or (
            "JOURNAL_MODE" in sql.upper()
            and "=" in sql
        )
        for sql in statements
    )


class FakeCursor:

    def __init__(self, row=None, rows=None):

        self.row = row
        self.rows = rows or []

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class SyntheticJournalConnection:
    """Pure simulation. Never opens a real SQLite connection."""

    def __init__(self, path, mode="delete"):

        self.path = path
        self.mode = mode
        self.in_transaction = False
        self.query_only = 0
        self.checkpoint_row = (0, 10, 10)
        self.statements = []

        self.settings = {
            "foreign_keys": 1,
            "busy_timeout": 15000,
            "synchronous": 2,
            "locking_mode": "normal",
            "recursive_triggers": 1,
            "read_uncommitted": 0,
            "cache_size": -2000,
            "wal_autocheckpoint": 1000,
            "journal_size_limit": 67108864,
            "mmap_size": 0,
            "page_size": 4096,
            "page_count": 10,
            "freelist_count": 2,
            "secure_delete": 0,
            "trusted_schema": 1,
            "user_version": 4
        }

    def execute(self, sql):

        self.statements.append(sql)

        if sql == "PRAGMA database_list":

            return FakeCursor(
                rows=[
                    (0, "main", str(self.path))
                ]
            )

        if sql == "PRAGMA query_only":

            return FakeCursor(
                (self.query_only,)
            )

        if sql in (
            "PRAGMA journal_mode",
            "PRAGMA main.journal_mode"
        ):

            return FakeCursor((self.mode,))

        if sql.startswith(
            "PRAGMA main.journal_mode="
        ):

            self.mode = (
                sql.split("=", 1)[1].lower()
            )

            return FakeCursor((self.mode,))

        if sql.startswith(
            "PRAGMA main.wal_checkpoint("
        ):

            assert self.mode == "wal"

            return FakeCursor(
                self.checkpoint_row
            )

        if sql.startswith("PRAGMA "):

            name = sql[7:]

            if name.startswith("main."):
                name = name[5:]

            if name in self.settings:

                return FakeCursor(
                    (self.settings[name],)
                )

        raise AssertionError(
            "Unexpected synthetic SQL: " + sql
        )

    def commit(self):
        raise AssertionError("Unexpected commit")

    def rollback(self):
        raise AssertionError("Unexpected rollback")

    def close(self):
        raise AssertionError("Unexpected close")


@pytest.mark.integration
def test_factory_configuration_diagnostics_consistency(
    connection
):

    settings = configuration.inspect_connection(
        connection
    )

    report = diagnostics.get_database_diagnostics(
        connection
    )

    assert report["configuration"] == settings

    assert report["journal"]["journal_mode"] == (
        wal.get_journal_mode(connection)
    )

    for name in (
        "synchronous",
        "foreign_keys",
        "recursive_triggers",
        "busy_timeout",
        "wal_autocheckpoint",
        "journal_size_limit",
        "page_size"
    ):

        assert report["journal"][name] == (
            settings[name]
        )


@pytest.mark.integration
def test_runtime_policy_consistent_across_modules():

    approved = (
        runtime_safety.is_wal_runtime_approved()
    )

    assert (
        checkpoint.is_checkpoint_runtime_approved()
        is approved
    )

    report = diagnostics.get_runtime_status()

    assert (
        report["checkpoint_runtime_approved"]
        is approved
    )

    assert (
        report["runtime_safety"]["wal_runtime_approved"]
        is approved
    )


@pytest.mark.integration
@pytest.mark.security
def test_unsafe_runtime_end_to_end(
    connection, database_path, unsafe_runtime
):

    before = digest(database_path)
    statements = []

    connection.set_trace_callback(
        statements.append
    )

    try:

        with pytest.raises(
            wal.WALConfigurationError
        ):
            wal.enable_wal(connection)

        with pytest.raises(
            checkpoint.CheckpointStateError
        ):
            checkpoint.run_checkpoint(connection)

        report = diagnostics.get_database_diagnostics(
            connection
        )

        assert wal.disable_wal(connection) == "delete"

    finally:
        connection.set_trace_callback(None)

    assert_no_maintenance_sql(statements)

    assert report["runtime"]["runtime_safety"][
        "status"
    ] == "BLOCKED"

    assert report["journal"][
        "checkpoint_preconditions_met"
    ] is False

    assert digest(database_path) == before

    assert_integrity(connection)


@pytest.mark.integration
@pytest.mark.parametrize("mode", MODES)
def test_delete_checkpoint_diagnostics_agreement(
    connection, mode
):

    report = diagnostics.get_journal_diagnostics(
        connection
    )

    assert report["enabled"] is False

    assert report[
        "checkpoint_preconditions_met"
    ] is False

    with pytest.raises(
        checkpoint.CheckpointStateError
    ):
        checkpoint.run_checkpoint(
            connection, mode
        )


@pytest.mark.integration
@pytest.mark.security
@pytest.mark.parametrize(
    "transaction_manager",
    [read_transaction, write_transaction]
)
def test_transaction_guards_agree(
    connection, transaction_manager
):

    with transaction_manager(connection):

        with pytest.raises(
            runtime_safety.UnsafeConnectionStateError
        ):
            runtime_safety.require_writable_state(
                connection
            )

        with pytest.raises(
            wal.WALConfigurationError
        ):
            wal.enable_wal(connection)

        with pytest.raises(
            wal.WALConfigurationError
        ):
            wal.disable_wal(connection)

        with pytest.raises(
            checkpoint.CheckpointStateError
        ):
            checkpoint.run_checkpoint(connection)

        report = diagnostics.get_journal_diagnostics(
            connection
        )

        assert report["in_transaction"] is True

        assert report[
            "checkpoint_preconditions_met"
        ] is False

        assert connection.in_transaction

    assert not connection.in_transaction


@pytest.mark.integration
def test_transaction_commit_after_maintenance_rejection(
    connection
):

    with write_transaction(connection):

        connection.execute(
            "INSERT INTO probe VALUES (1, 'committed')"
        )

        with pytest.raises(
            wal.WALConfigurationError
        ):
            wal.disable_wal(connection)

        with pytest.raises(
            checkpoint.CheckpointStateError
        ):
            checkpoint.run_checkpoint(connection)

        diagnostics.get_database_diagnostics(
            connection
        )

    assert connection.execute(
        "SELECT value FROM probe"
    ).fetchone()[0] == "committed"

    assert_integrity(connection)


@pytest.mark.integration
def test_transaction_rollback_after_maintenance_rejection(
    connection
):

    with pytest.raises(
        checkpoint.CheckpointStateError
    ):

        with write_transaction(connection):

            connection.execute(
                "INSERT INTO probe VALUES (1, 'pending')"
            )

            diagnostics.get_database_diagnostics(
                connection
            )

            checkpoint.run_checkpoint(connection)

    assert not connection.in_transaction

    assert connection.execute(
        "SELECT COUNT(*) FROM probe"
    ).fetchone()[0] == 0

    assert_integrity(connection)


@pytest.mark.integration
@pytest.mark.security
def test_query_only_guards_agree(
    connection, database_path
):

    before = digest(database_path)

    connection.execute("PRAGMA query_only=ON")

    statements = []

    connection.set_trace_callback(
        statements.append
    )

    try:

        with pytest.raises(
            runtime_safety.UnsafeConnectionStateError
        ):
            runtime_safety.require_writable_state(
                connection
            )

        with pytest.raises(
            wal.WALConfigurationError
        ):
            wal.enable_wal(connection)

        with pytest.raises(
            wal.WALConfigurationError
        ):
            wal.disable_wal(connection)

        with pytest.raises(
            checkpoint.CheckpointStateError
        ):
            checkpoint.run_checkpoint(connection)

        report = diagnostics.get_database_diagnostics(
            connection
        )

        assert report["journal"]["query_only"] is True

        assert report["journal"][
            "checkpoint_preconditions_met"
        ] is False

    finally:
        connection.set_trace_callback(None)

    assert_no_maintenance_sql(statements)

    assert runtime_safety.is_query_only(
        connection
    ) is True

    connection.execute("PRAGMA query_only=OFF")

    assert digest(database_path) == before

    assert_integrity(connection)


@pytest.mark.integration
def test_configuration_and_journal_reconnect(
    database_path
):

    with db(database_path) as connection:

        connection.execute(
            "CREATE TABLE probe (id INTEGER)"
        )

        assert wal.disable_wal(connection) == "delete"

    with db(database_path) as connection:

        report = diagnostics.get_database_diagnostics(
            connection
        )

        assert report["journal"][
            "journal_mode"
        ] == "delete"

        assert report["configuration"][
            "foreign_keys"
        ] == 1

        assert report["configuration"][
            "recursive_triggers"
        ] == 1

        assert report["configuration"][
            "busy_timeout"
        ] == 15000

        assert_integrity(connection)


@pytest.mark.integration
def test_observational_modules_preserve_database(
    connection, database_path
):

    before = digest(database_path)
    statements = []

    connection.set_trace_callback(
        statements.append
    )

    try:

        configuration.inspect_connection(connection)

        wal.get_wal_status(connection)

        runtime_safety.is_query_only(connection)

        report = diagnostics.get_database_diagnostics(
            connection
        )

        json.dumps(report)

    finally:
        connection.set_trace_callback(None)

    assert_no_maintenance_sql(statements)

    assert all(
        sql.upper().startswith("PRAGMA ")
        and "=" not in sql
        for sql in statements
    )

    assert digest(database_path) == before

    assert not connection.in_transaction


@pytest.mark.integration
@pytest.mark.security
def test_recursive_trigger_protection_preserved(
    connection
):

    connection.execute(
        "CREATE TABLE protected_record ("
        "id INTEGER PRIMARY KEY, value TEXT)"
    )

    connection.execute(
        "CREATE TRIGGER protected_delete "
        "BEFORE DELETE ON protected_record "
        "BEGIN SELECT RAISE(ABORT, 'protected'); END"
    )

    connection.execute(
        "INSERT INTO protected_record "
        "VALUES (1, 'original')"
    )

    connection.commit()

    wal.disable_wal(connection)

    diagnostics.get_database_diagnostics(connection)

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "INSERT OR REPLACE INTO protected_record "
            "VALUES (1, 'replacement')"
        )

    connection.rollback()

    assert connection.execute(
        "SELECT value FROM protected_record"
    ).fetchone()[0] == "original"

    assert_integrity(connection)


@pytest.mark.integration
def test_foreign_key_protection_preserved(connection):

    connection.execute(
        "CREATE TABLE parent (id INTEGER PRIMARY KEY)"
    )

    connection.execute(
        "CREATE TABLE child ("
        "parent_id INTEGER REFERENCES parent(id))"
    )

    connection.commit()

    wal.disable_wal(connection)

    diagnostics.get_database_diagnostics(connection)

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "INSERT INTO child VALUES (999)"
        )

    connection.rollback()

    assert_integrity(connection)


@pytest.mark.unit
@pytest.mark.parametrize("mode", MODES)
def test_simulated_full_journal_lifecycle(
    tmp_path,
    simulated_approved_runtime,
    mode
):

    # No real SQLite database is opened.

    path = tmp_path / "synthetic.db"

    path.write_bytes(b"x" * 4096)

    connection = SyntheticJournalConnection(path)

    assert wal.get_journal_mode(connection) == "delete"

    before = diagnostics.get_journal_diagnostics(
        connection
    )

    assert before[
        "checkpoint_preconditions_met"
    ] is False

    assert wal.enable_wal(connection) == "wal"

    assert wal.require_wal(connection) == "wal"

    enabled = diagnostics.get_journal_diagnostics(
        connection
    )

    assert enabled[
        "checkpoint_preconditions_met"
    ] is True

    result = checkpoint.run_checkpoint(
        connection, mode
    )

    assert result.complete is True

    assert result.mode == mode

    assert result.status == "COMPLETE"

    assert wal.disable_wal(connection) == "delete"

    after = diagnostics.get_journal_diagnostics(
        connection
    )

    assert after[
        "checkpoint_preconditions_met"
    ] is False

    mutations = [
        sql
        for sql in connection.statements
        if "journal_mode=" in sql
        or "wal_checkpoint(" in sql
    ]

    assert mutations == [
        "PRAGMA main.journal_mode=WAL",
        "PRAGMA main.wal_checkpoint(" + mode + ")",
        "PRAGMA main.journal_mode=DELETE"
    ]


@pytest.mark.unit
@pytest.mark.parametrize(
    "row,expected",
    [
        ((0, 10, 10), "COMPLETE"),
        ((0, 10, 4), "PARTIAL"),
        ((1, 10, 4), "BUSY"),
        ((1, 10, 10), "BUSY")
    ]
)
def test_simulated_checkpoint_outcomes(
    tmp_path,
    simulated_approved_runtime,
    row,
    expected
):

    connection = SyntheticJournalConnection(
        tmp_path / "synthetic.db",
        mode="wal"
    )

    connection.checkpoint_row = row

    result = checkpoint.run_checkpoint(
        connection, "FULL"
    )

    assert result.status == expected

    assert wal.get_journal_mode(connection) == "wal"

    assert json.loads(
        json.dumps(result.as_dict())
    ) == result.as_dict()


@pytest.mark.unit
@pytest.mark.security
def test_simulated_unsafe_existing_wal_recovery(
    tmp_path, unsafe_runtime
):

    connection = SyntheticJournalConnection(
        tmp_path / "synthetic.db",
        mode="wal"
    )

    report = diagnostics.get_journal_diagnostics(
        connection
    )

    assert report["enabled"] is True

    assert report[
        "checkpoint_preconditions_met"
    ] is False

    with pytest.raises(
        wal.WALConfigurationError
    ):
        wal.enable_wal(connection)

    with pytest.raises(
        checkpoint.CheckpointRuntimeError
    ):
        checkpoint.run_checkpoint(connection)

    assert_no_maintenance_sql(
        connection.statements
    )

    assert wal.disable_wal(connection) == "delete"

    mutations = [
        sql
        for sql in connection.statements
        if "journal_mode=" in sql
        or "wal_checkpoint(" in sql
    ]

    assert mutations == [
        "PRAGMA main.journal_mode=DELETE"
    ]


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "active,query_only",
    [
        (True, 0),
        (False, 1),
        (True, 1)
    ]
)
def test_simulated_wal_state_guards(
    tmp_path,
    simulated_approved_runtime,
    active,
    query_only
):

    connection = SyntheticJournalConnection(
        tmp_path / "synthetic.db",
        mode="wal"
    )

    connection.in_transaction = active
    connection.query_only = query_only

    report = diagnostics.get_journal_diagnostics(
        connection
    )

    assert report[
        "checkpoint_preconditions_met"
    ] is False

    with pytest.raises(
        wal.WALConfigurationError
    ):
        wal.enable_wal(connection)

    with pytest.raises(
        wal.WALConfigurationError
    ):
        wal.disable_wal(connection)

    with pytest.raises(
        checkpoint.CheckpointStateError
    ):
        checkpoint.run_checkpoint(connection)

    assert_no_maintenance_sql(
        connection.statements
    )


@pytest.mark.unit
def test_simulated_storage_and_checkpoint_consistency(
    tmp_path, simulated_approved_runtime
):

    path = tmp_path / "synthetic.db"

    path.write_bytes(b"x" * 4096)

    wal_path = Path(str(path) + "-wal")
    shm_path = Path(str(path) + "-shm")

    wal_path.write_bytes(b"x" * 8192)
    shm_path.write_bytes(b"x" * 32768)

    connection = SyntheticJournalConnection(
        path, mode="wal"
    )

    report = diagnostics.get_database_diagnostics(
        connection
    )

    assert report["storage"][
        "total_size_bytes"
    ] == 45056

    assert report["journal"]["enabled"] is True

    assert report["journal"][
        "checkpoint_preconditions_met"
    ] is True

    result = checkpoint.run_checkpoint(connection)

    assert result.complete is True

    # Simulation does not change physical files.

    assert wal_path.stat().st_size == 8192

    assert shm_path.stat().st_size == 32768


@pytest.mark.integration
def test_journal_file_handle_release(database_path):

    with db(database_path) as connection:

        connection.execute(
            "CREATE TABLE probe (id INTEGER)"
        )

        wal.disable_wal(connection)

        diagnostics.get_database_diagnostics(
            connection
        )

    renamed = database_path.with_suffix(".renamed")

    database_path.rename(renamed)
    renamed.rename(database_path)

    assert not any(
        Path(str(database_path) + suffix).exists()
        for suffix in ("-wal", "-shm", "-journal")
    )


# These tests must use the actual linked SQLite runtime.
# No version monkeypatching is permitted here.
# They remain skipped on the current unsafe runtime.


@pytest.mark.integration
@requires_real_wal
@pytest.mark.parametrize("mode", MODES)
def test_real_wal_lifecycle_when_approved(
    connection, mode
):

    runtime_safety.require_wal_runtime()

    assert wal.enable_wal(connection) == "wal"

    try:

        with write_transaction(connection):

            connection.execute(
                "INSERT INTO probe VALUES (1, 'wal')"
            )

        report = diagnostics.get_journal_diagnostics(
            connection
        )

        assert report[
            "checkpoint_preconditions_met"
        ] is True

        result = checkpoint.run_checkpoint(
            connection, mode
        )

        assert result.complete is True

        assert_integrity(connection)

    finally:

        wal.disable_wal(connection)

    assert wal.get_journal_mode(connection) == "delete"

    assert connection.execute(
        "SELECT value FROM probe"
    ).fetchone()[0] == "wal"


@pytest.mark.integration
@requires_real_wal
def test_real_wal_reader_writer_snapshot_when_approved(
    database_path
):

    runtime_safety.require_wal_runtime()

    with closing(db(database_path)) as writer:

        writer.execute(
            "CREATE TABLE probe ("
            "id INTEGER PRIMARY KEY, value TEXT)"
        )

        writer.execute(
            "INSERT INTO probe VALUES (1, 'original')"
        )

        writer.commit()

        wal.enable_wal(writer)

        try:

            with closing(db(database_path)) as reader:

                with read_transaction(reader):

                    assert reader.execute(
                        "SELECT value FROM probe"
                    ).fetchone()[0] == "original"

                    with write_transaction(writer):

                        writer.execute(
                            "UPDATE probe SET value='updated'"
                        )

                    assert reader.execute(
                        "SELECT value FROM probe"
                    ).fetchone()[0] == "original"

                assert reader.execute(
                    "SELECT value FROM probe"
                ).fetchone()[0] == "updated"

            result = checkpoint.run_checkpoint(
                writer, "TRUNCATE"
            )

            assert result.complete is True

            assert_integrity(writer)

        finally:

            wal.disable_wal(writer)


@pytest.mark.integration
@requires_real_wal
def test_real_wal_rollback_when_approved(
    connection
):

    runtime_safety.require_wal_runtime()

    wal.enable_wal(connection)

    try:

        with pytest.raises(RuntimeError):

            with write_transaction(connection):

                connection.execute(
                    "INSERT INTO probe VALUES (1, 'pending')"
                )

                raise RuntimeError("Injected rollback")

        assert connection.execute(
            "SELECT COUNT(*) FROM probe"
        ).fetchone()[0] == 0

        result = checkpoint.run_checkpoint(
            connection, "TRUNCATE"
        )

        assert result.complete is True

        assert_integrity(connection)

    finally:

        wal.disable_wal(connection)
