"""Regression tests for explicit SQLite checkpoint management."""

import hashlib
from pathlib import Path
import json
from backend.database.provider import sqlite3

from contextlib import closing
from dataclasses import FrozenInstanceError

import pytest

from backend.database.db import db
from backend.database import checkpoint, runtime_safety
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


@pytest.fixture
def database_path(tmp_path):
    return tmp_path / "checkpoint_test.db"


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

    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class FakeConnection:
    """Simulation only; never executes real SQLite SQL."""

    def __init__(
        self,
        mode="wal",
        row=(0, 10, 10),
        active=False,
        query_only=0,
        fail=False
    ):

        self.mode = mode
        self.row = row
        self.in_transaction = active
        self.query_only = query_only
        self.fail = fail
        self.statements = []

    def execute(self, sql):

        self.statements.append(sql)

        if sql == "PRAGMA query_only":
            return FakeCursor((self.query_only,))

        if sql == "PRAGMA main.journal_mode":
            return FakeCursor((self.mode,))

        if sql.startswith(
            "PRAGMA main.wal_checkpoint("
        ):

            if self.fail:
                raise sqlite3.OperationalError(
                    "Injected checkpoint failure"
                )

            return FakeCursor(self.row)

        raise AssertionError(
            "Unexpected SQL: " + sql
        )

    def commit(self):
        raise AssertionError(
            "Checkpoint must not commit"
        )

    def rollback(self):
        raise AssertionError(
            "Checkpoint must not roll back"
        )

    def close(self):
        raise AssertionError(
            "Checkpoint must not close connection"
        )


@pytest.mark.unit
def test_checkpoint_mode_inventory():

    assert checkpoint.VALID_CHECKPOINT_MODES == (
        frozenset(MODES)
    )


@pytest.mark.unit
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "style",
    ["upper", "lower", "whitespace"]
)
def test_checkpoint_mode_normalization(
    mode, style
):

    value = {
        "upper": mode,
        "lower": mode.lower(),
        "whitespace": "  " + mode.lower() + "  "
    }[style]

    assert checkpoint.normalize_checkpoint_mode(
        value
    ) == mode


@pytest.mark.unit
@pytest.mark.parametrize(
    "mode",
    [
        None,
        1,
        True,
        [],
        {},
        b"PASSIVE",
        ""
    ]
)
def test_invalid_checkpoint_mode(mode):

    with pytest.raises(
        checkpoint.CheckpointModeError
    ):
        checkpoint.normalize_checkpoint_mode(mode)


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "mode",
    [
        "DELETE",
        "WAL",
        "OFF",
        "INVALID",
        "PASSIVE); DROP TABLE probe; --"
    ]
)
def test_unsupported_mode_rejected_before_sql(mode):

    connection = FakeConnection()

    with pytest.raises(
        checkpoint.CheckpointModeError
    ):
        checkpoint.run_checkpoint(
            connection, mode
        )

    assert connection.statements == []


@pytest.mark.unit
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "row,status,complete,partial",
    [
        ((0, 10, 10), "COMPLETE", True, False),
        ((0, 10, 5), "PARTIAL", False, True),
        ((1, 10, 10), "BUSY", False, False),
        ((1, 10, 5), "BUSY", False, True),
        ((0, 0, 0), "COMPLETE", True, False),
        ((0, 10, 0), "PARTIAL", False, True)
    ]
)
def test_checkpoint_result_classification(
    mode, row, status, complete, partial
):

    result = checkpoint.parse_checkpoint_result(
        mode=mode,
        row=row
    )

    assert result.mode == mode
    assert result.busy is bool(row[0])
    assert result.log_frames == row[1]
    assert result.checkpointed_frames == row[2]

    assert result.remaining_frames == (
        row[1] - row[2]
    )

    assert result.complete is complete
    assert result.partial is partial
    assert result.status == status


@pytest.mark.unit
def test_result_mode_normalized():

    result = checkpoint.parse_checkpoint_result(
        "  passive  ",
        (0, 1, 1)
    )

    assert result.mode == "PASSIVE"


@pytest.mark.unit
def test_result_is_immutable():

    result = checkpoint.parse_checkpoint_result(
        "PASSIVE",
        (0, 10, 10)
    )

    with pytest.raises(FrozenInstanceError):
        result.busy = True


@pytest.mark.unit
def test_result_dictionary_contract():

    result = checkpoint.parse_checkpoint_result(
        "FULL",
        (1, 12, 8)
    )

    assert result.as_dict() == {
        "mode": "FULL",
        "busy": True,
        "log_frames": 12,
        "checkpointed_frames": 8,
        "remaining_frames": 4,
        "complete": False,
        "partial": True,
        "status": "BUSY"
    }


@pytest.mark.unit
def test_result_json_serialization():

    result = checkpoint.parse_checkpoint_result(
        "RESTART",
        (0, 10, 10)
    )

    assert json.loads(
        json.dumps(result.as_dict())
    ) == result.as_dict()


@pytest.mark.unit
@pytest.mark.parametrize(
    "row",
    [
        None,
        (),
        (0,),
        (0, 1),
        (0, 1, 1, 1)
    ]
)
def test_invalid_result_shape(row):

    with pytest.raises(
        checkpoint.CheckpointError,
        match="Invalid checkpoint result"
    ):
        checkpoint.parse_checkpoint_result(
            "PASSIVE", row
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    "row",
    [
        (False, 1, 1),
        (0, True, 1),
        (0, 1, False),
        ("0", 1, 1),
        (0, "1", 1),
        (0, 1, "1"),
        (0, 1.0, 1),
        (0, 1, None)
    ]
)
def test_invalid_result_types(row):

    with pytest.raises(
        checkpoint.CheckpointError,
        match="Invalid checkpoint result types"
    ):
        checkpoint.parse_checkpoint_result(
            "PASSIVE", row
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    "busy",
    [-1, 2, 10]
)
def test_invalid_busy_status(busy):

    with pytest.raises(
        checkpoint.CheckpointError,
        match="Invalid checkpoint busy status"
    ):
        checkpoint.parse_checkpoint_result(
            "PASSIVE",
            (busy, 10, 10)
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    "row",
    [
        (0, -1, -1),
        (0, -1, 0),
        (0, 10, -1),
        (1, -1, 5),
        (1, 5, -1),
        (1, -2, -2),
        (1, -1, -2),
        (1, -2, -1),
        (0, -2, -2)
    ]
)
def test_unavailable_frame_counts(row):

    with pytest.raises(
        checkpoint.CheckpointError,
        match="WAL frame counts are unavailable"
    ):
        checkpoint.parse_checkpoint_result(
            "PASSIVE", row
        )


@pytest.mark.unit
@pytest.mark.parametrize("mode", MODES)
def test_busy_with_unavailable_frame_counts(mode):

    result = checkpoint.parse_checkpoint_result(
        mode,
        (1, -1, -1)
    )

    assert result.status == "BUSY"
    assert result.busy is True
    assert result.complete is False
    assert result.log_frames is None
    assert result.checkpointed_frames is None
    assert result.remaining_frames is None
    assert result.partial is False
    assert result.mode == mode

    assert result.as_dict() == {
        "mode": mode,
        "busy": True,
        "log_frames": None,
        "checkpointed_frames": None,
        "remaining_frames": None,
        "complete": False,
        "partial": False,
        "status": "BUSY"
    }

    assert json.loads(
        json.dumps(result.as_dict())
    ) == result.as_dict()


@pytest.mark.unit
@pytest.mark.parametrize(
    "row",
    [
        (0, 0, 1),
        (0, 5, 10),
        (1, 5, 10)
    ]
)
def test_impossible_frame_counts(row):

    with pytest.raises(
        checkpoint.CheckpointError,
        match="Invalid checkpoint frame counts"
    ):
        checkpoint.parse_checkpoint_result(
            "PASSIVE", row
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
def test_checkpoint_runtime_policy(
    monkeypatch, version, approved
):

    monkeypatch.setattr(
        runtime_safety,
        "get_sqlite_runtime_version",
        lambda: version
    )

    assert (
        checkpoint.is_checkpoint_runtime_approved()
        is approved
    )

    if approved:
        checkpoint.require_checkpoint_runtime()
    else:
        with pytest.raises(
            checkpoint.CheckpointRuntimeError
        ) as caught:

            checkpoint.require_checkpoint_runtime()

        assert isinstance(
            caught.value.__cause__,
            runtime_safety.UnsafeSQLiteRuntimeError
        )


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize("mode", MODES)
def test_unsafe_runtime_blocks_checkpoint(
    mode, unsafe_runtime
):

    connection = FakeConnection()

    with pytest.raises(
        checkpoint.CheckpointRuntimeError
    ):
        checkpoint.run_checkpoint(
            connection, mode
        )

    assert not any(
        "wal_checkpoint(" in sql
        for sql in connection.statements
    )


@pytest.mark.unit
@pytest.mark.parametrize("mode", MODES)
def test_simulated_checkpoint_execution(
    mode, approved_simulated_runtime
):

    connection = FakeConnection(
        row=(0, 10, 8)
    )

    result = checkpoint.run_checkpoint(
        connection, mode.lower()
    )

    assert result.mode == mode
    assert result.status == "PARTIAL"

    assert connection.statements == [
        "PRAGMA query_only",
        "PRAGMA main.journal_mode",
        "PRAGMA main.wal_checkpoint(" + mode + ")"
    ]


@pytest.mark.unit
def test_default_checkpoint_mode(
    approved_simulated_runtime
):

    connection = FakeConnection()

    result = checkpoint.run_checkpoint(
        connection
    )

    assert result.mode == "PASSIVE"

    assert connection.statements[-1] == (
        "PRAGMA main.wal_checkpoint(PASSIVE)"
    )


@pytest.mark.unit
def test_checkpoint_sql_error_wrapped(
    approved_simulated_runtime
):

    connection = FakeConnection(fail=True)

    with pytest.raises(
        checkpoint.CheckpointError,
        match="Checkpoint execution failed"
    ) as caught:

        checkpoint.run_checkpoint(connection)

    assert isinstance(
        caught.value.__cause__,
        sqlite3.OperationalError
    )


@pytest.mark.unit
def test_invalid_execution_result_rejected(
    approved_simulated_runtime
):

    connection = FakeConnection(row=None)

    with pytest.raises(
        checkpoint.CheckpointError,
        match="Invalid checkpoint result"
    ):
        checkpoint.run_checkpoint(connection)


@pytest.mark.integration
@pytest.mark.parametrize("mode", MODES)
def test_delete_database_checkpoint_rejected(
    connection, mode
):

    statements = []

    connection.set_trace_callback(
        statements.append
    )

    try:

        with pytest.raises(
            checkpoint.CheckpointStateError,
            match="requires WAL mode"
        ):
            checkpoint.run_checkpoint(
                connection, mode
            )

    finally:
        connection.set_trace_callback(None)

    assert not any(
        "WAL_CHECKPOINT" in sql.upper()
        for sql in statements
    )

    assert connection.execute(
        "PRAGMA journal_mode"
    ).fetchone()[0] == "delete"


@pytest.mark.integration
def test_memory_checkpoint_rejected():

    with closing(db(":memory:")) as connection:

        with pytest.raises(
            checkpoint.CheckpointStateError
        ):
            checkpoint.run_checkpoint(connection)


@pytest.mark.integration
@pytest.mark.security
@pytest.mark.parametrize(
    "mode",
    ["DEFERRED", "IMMEDIATE", "EXCLUSIVE"]
)
def test_active_transaction_blocks_checkpoint(
    connection, mode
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
            checkpoint.CheckpointStateError
        ) as caught:

            checkpoint.run_checkpoint(connection)

    finally:
        connection.set_trace_callback(None)

    assert isinstance(
        caught.value.__cause__,
        runtime_safety.UnsafeConnectionStateError
    )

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
def test_read_transaction_preserved(connection):

    with read_transaction(connection):

        with pytest.raises(
            checkpoint.CheckpointStateError
        ):
            checkpoint.run_checkpoint(connection)

        assert connection.in_transaction

        assert connection.execute(
            "SELECT COUNT(*) FROM probe"
        ).fetchone()[0] == 0

    assert not connection.in_transaction


@pytest.mark.integration
def test_write_transaction_commit_preserved(
    connection
):

    with write_transaction(connection):

        connection.execute(
            "INSERT INTO probe VALUES (1, 'committed')"
        )

        with pytest.raises(
            checkpoint.CheckpointStateError
        ):
            checkpoint.run_checkpoint(connection)

        assert connection.in_transaction

    assert connection.execute(
        "SELECT value FROM probe"
    ).fetchone()[0] == "committed"


@pytest.mark.integration
def test_write_transaction_rollback_preserved(
    connection
):

    with pytest.raises(
        checkpoint.CheckpointStateError
    ):

        with write_transaction(connection):

            connection.execute(
                "INSERT INTO probe VALUES (1, 'pending')"
            )

            checkpoint.run_checkpoint(connection)

    assert not connection.in_transaction

    assert connection.execute(
        "SELECT COUNT(*) FROM probe"
    ).fetchone()[0] == 0


@pytest.mark.integration
@pytest.mark.security
@pytest.mark.parametrize("mode", MODES)
def test_query_only_blocks_checkpoint(
    connection, mode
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
            checkpoint.CheckpointStateError,
            match="query-only"
        ):
            checkpoint.run_checkpoint(
                connection, mode
            )

    finally:
        connection.set_trace_callback(None)

    assert not any(
        "WAL_CHECKPOINT" in sql.upper()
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
    "value",
    [2, -1, "0", False]
)
def test_invalid_query_only_state_rejected(
    value, approved_simulated_runtime
):

    connection = FakeConnection(
        query_only=value
    )

    with pytest.raises(
        checkpoint.CheckpointStateError
    ):
        checkpoint.run_checkpoint(connection)

    assert not any(
        "wal_checkpoint(" in sql
        for sql in connection.statements
    )


@pytest.mark.integration
def test_rejected_checkpoint_preserves_database(
    connection, database_path
):

    before = hashlib.sha256(
        database_path.read_bytes()
    ).hexdigest()

    with pytest.raises(
        checkpoint.CheckpointStateError
    ):
        checkpoint.run_checkpoint(connection)

    assert hashlib.sha256(
        database_path.read_bytes()
    ).hexdigest() == before

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.integration
def test_checkpoint_connection_ownership(
    connection
):

    with pytest.raises(
        checkpoint.CheckpointStateError
    ):
        checkpoint.run_checkpoint(connection)

    connection.execute(
        "INSERT INTO probe VALUES (1, 'usable')"
    )

    connection.commit()

    assert connection.execute(
        "SELECT value FROM probe"
    ).fetchone()[0] == "usable"


@pytest.mark.integration
def test_checkpoint_file_handle_release(
    database_path
):

    with db(database_path) as connection:

        connection.execute(
            "CREATE TABLE probe (id INTEGER)"
        )

    with db(database_path) as connection:

        with pytest.raises(
            checkpoint.CheckpointStateError
        ):
            checkpoint.run_checkpoint(connection)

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



@pytest.mark.unit
@pytest.mark.parametrize("mode", MODES)
def test_simulated_busy_without_frame_counts(
    mode, approved_simulated_runtime
):

    connection = FakeConnection(
        row=(1, -1, -1)
    )

    result = checkpoint.run_checkpoint(
        connection, mode
    )

    assert result.mode == mode
    assert result.status == "BUSY"
    assert result.busy is True
    assert result.complete is False
    assert result.partial is False
    assert result.log_frames is None
    assert result.checkpointed_frames is None
    assert result.remaining_frames is None

    assert connection.statements == [
        "PRAGMA query_only",
        "PRAGMA main.journal_mode",
        "PRAGMA main.wal_checkpoint(" + mode + ")"
    ]
