from backend.database.provider import sqlite3
from contextlib import closing

import pytest

from backend.database.transactions import (
    transaction,
    read_transaction,
    write_transaction,
    ActiveTransactionError,
    TransactionStateError,
)


pytestmark = pytest.mark.unit


@pytest.fixture
def connection():

    with closing(sqlite3.connect(":memory:")) as conn:

        conn.execute("PRAGMA foreign_keys=ON")

        conn.execute(
            "CREATE TABLE entries ("
            "id INTEGER PRIMARY KEY, "
            "value TEXT NOT NULL UNIQUE)"
        )

        conn.commit()

        yield conn


def values(connection):

    return [
        row[0]
        for row in connection.execute(
            "SELECT value FROM entries ORDER BY id"
        ).fetchall()
    ]


def insert(connection, value):

    connection.execute(
        "INSERT INTO entries(value) VALUES (?)",
        (value,)
    )


def test_successful_write_commits(connection):

    with write_transaction(connection) as active:

        assert active is connection
        assert active.in_transaction

        insert(active, "first")

    assert not connection.in_transaction
    assert values(connection) == ["first"]


def test_multiple_operations_commit_together(connection):

    with write_transaction(connection):

        insert(connection, "first")
        insert(connection, "second")
        insert(connection, "third")

    assert values(connection) == [
        "first", "second", "third"
    ]


def test_exception_rolls_back_all_operations(connection):

    with pytest.raises(RuntimeError, match="forced failure"):

        with write_transaction(connection):

            insert(connection, "first")
            insert(connection, "second")

            raise RuntimeError("forced failure")

    assert not connection.in_transaction
    assert values(connection) == []


def test_rollback_preserves_previous_commits(connection):

    with write_transaction(connection):
        insert(connection, "existing")

    with pytest.raises(ValueError):

        with write_transaction(connection):

            insert(connection, "temporary")

            raise ValueError("rollback")

    assert values(connection) == ["existing"]


def test_constraint_failure_rolls_back_transaction(connection):

    with pytest.raises(sqlite3.IntegrityError):

        with write_transaction(connection):

            insert(connection, "duplicate")
            insert(connection, "duplicate")

    assert not connection.in_transaction
    assert values(connection) == []


@pytest.mark.parametrize(
    "error_type",
    [KeyboardInterrupt, SystemExit, GeneratorExit]
)
def test_base_exception_triggers_rollback(
    connection,
    error_type
):

    with pytest.raises(error_type):

        with write_transaction(connection):

            insert(connection, "temporary")

            raise error_type("forced interruption")

    assert not connection.in_transaction
    assert values(connection) == []


@pytest.mark.parametrize(
    "mode",
    [
        "DEFERRED",
        "IMMEDIATE",
        "EXCLUSIVE",
        "deferred",
        " immediate ",
        "exclusive"
    ]
)
def test_supported_transaction_modes(connection, mode):

    with transaction(connection, mode=mode) as active:

        assert active is connection
        assert active.in_transaction

        insert(active, "valid")

    assert not connection.in_transaction
    assert values(connection) == ["valid"]


@pytest.mark.parametrize(
    "mode",
    [
        "",
        "INVALID",
        "BEGIN IMMEDIATE",
        "IMMEDIATE; DROP TABLE entries",
        None,
        123,
        True
    ]
)
def test_invalid_transaction_modes_rejected(
    connection,
    mode
):

    with pytest.raises(ValueError):

        with transaction(connection, mode=mode):
            pytest.fail("Invalid mode was accepted")

    assert not connection.in_transaction
    assert values(connection) == []


def test_nested_transaction_rejected(connection):

    with write_transaction(connection):

        insert(connection, "outer")

        with pytest.raises(ActiveTransactionError):

            with write_transaction(connection):
                pytest.fail("Nested transaction accepted")

        assert connection.in_transaction

    assert values(connection) == ["outer"]


def test_existing_transaction_is_not_rolled_back(connection):

    insert(connection, "caller-owned")

    assert connection.in_transaction

    with pytest.raises(ActiveTransactionError):

        with write_transaction(connection):
            pytest.fail("Active transaction accepted")

    assert connection.in_transaction
    assert values(connection) == ["caller-owned"]

    connection.rollback()

    assert values(connection) == []


def test_read_transaction_lifecycle(connection):

    with write_transaction(connection):
        insert(connection, "existing")

    with read_transaction(connection) as active:

        assert active is connection
        assert active.in_transaction
        assert values(active) == ["existing"]

    assert not connection.in_transaction


def test_manual_rollback_detected(connection):

    with pytest.raises(TransactionStateError):

        with write_transaction(connection):

            insert(connection, "temporary")

            connection.rollback()

    assert not connection.in_transaction
    assert values(connection) == []


def test_manual_commit_detected(connection):

    with pytest.raises(TransactionStateError):

        with write_transaction(connection):

            insert(connection, "manually-committed")

            connection.commit()

    # A completed manual commit cannot be undone.
    # The manager detects the contract violation.

    assert not connection.in_transaction

    assert values(connection) == [
        "manually-committed"
    ]


def test_connection_reusable_after_rollback(connection):

    with pytest.raises(RuntimeError):

        with write_transaction(connection):

            insert(connection, "discarded")

            raise RuntimeError("forced failure")

    with write_transaction(connection):

        insert(connection, "recovered")

    assert values(connection) == ["recovered"]


def test_database_integrity_after_repeated_rollbacks(connection):

    for index in range(20):

        with pytest.raises(RuntimeError):

            with write_transaction(connection):

                insert(connection, str(index))

                raise RuntimeError("forced rollback")

    assert values(connection) == []

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
