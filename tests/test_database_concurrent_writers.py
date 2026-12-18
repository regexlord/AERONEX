"""Concurrent writer and transaction atomicity tests."""

from backend.database.provider import sqlite3
import threading

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from backend.database.db import db
from backend.database.transactions import (
    write_transaction,
    read_transaction,
    ActiveTransactionError
)
from backend.database.runtime_safety import (
    UnsafeConnectionStateError
)


pytestmark = pytest.mark.integration

WAIT_SECONDS = 30


@pytest.fixture
def writer_database(tmp_path):

    path = tmp_path / "concurrent_writers.db"

    with db(path) as connection:

        assert connection.execute(
            "PRAGMA journal_mode"
        ).fetchone()[0] == "delete"

        connection.execute(
            "CREATE TABLE counter ("
            "id INTEGER PRIMARY KEY, "
            "value INTEGER NOT NULL)"
        )

        connection.execute(
            "INSERT INTO counter VALUES (1, 0)"
        )

        connection.execute(
            "CREATE TABLE entries ("
            "id INTEGER PRIMARY KEY, "
            "name TEXT NOT NULL UNIQUE)"
        )

        connection.execute(
            "CREATE TABLE child_entries ("
            "id INTEGER PRIMARY KEY, "
            "parent_id INTEGER NOT NULL "
            "REFERENCES entries(id))"
        )

    return path


def run_workers(count, worker):

    barrier = threading.Barrier(count)

    def execute(index):
        barrier.wait(timeout=WAIT_SECONDS)
        return worker(index)

    with ThreadPoolExecutor(
        max_workers=count
    ) as executor:

        futures = [
            executor.submit(execute, index)
            for index in range(count)
        ]

        return [
            future.result(timeout=WAIT_SECONDS)
            for future in futures
        ]


def read_counter(connection):

    return connection.execute(
        "SELECT value FROM counter WHERE id=1"
    ).fetchone()[0]


def verify_integrity(connection):

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize("workers", [2, 4, 8, 16])
def test_concurrent_writer_no_lost_updates(
    writer_database,
    workers
):

    iterations = 10

    def worker(index):

        with closing(db(writer_database)) as connection:

            for _ in range(iterations):

                with write_transaction(connection):

                    previous = read_counter(connection)

                    connection.execute(
                        "UPDATE counter SET value=? "
                        "WHERE id=1",
                        (previous + 1,)
                    )

            assert not connection.in_transaction

        return index

    assert sorted(
        run_workers(workers, worker)
    ) == list(range(workers))

    with db(writer_database) as connection:

        assert read_counter(connection) == (
            workers * iterations
        )

        verify_integrity(connection)


@pytest.mark.parametrize("workers", [2, 4, 8, 16])
def test_concurrent_unique_record_creation(
    writer_database,
    workers
):

    def worker(index):

        with db(writer_database) as connection:

            with write_transaction(connection):

                result = connection.execute(
                    "INSERT INTO entries(name) VALUES(?)",
                    ("writer-" + str(index),)
                )

                return result.lastrowid

    ids = run_workers(workers, worker)

    assert len(set(ids)) == workers

    with db(writer_database) as connection:

        rows = connection.execute(
            "SELECT name FROM entries"
        ).fetchall()

        assert {row[0] for row in rows} == {
            "writer-" + str(index)
            for index in range(workers)
        }

        verify_integrity(connection)


@pytest.mark.parametrize("workers", [2, 4, 8, 16])
def test_concurrent_duplicate_record_conflict(
    writer_database,
    workers
):

    def worker(index):

        with closing(db(writer_database)) as connection:

            try:

                with write_transaction(connection):

                    connection.execute(
                        "INSERT INTO entries(name) VALUES(?)",
                        ("shared-name",)
                    )

            except sqlite3.IntegrityError:

                assert not connection.in_transaction

                return "conflict"

            return "created"

    results = run_workers(workers, worker)

    assert results.count("created") == 1
    assert results.count("conflict") == workers - 1

    with db(writer_database) as connection:

        assert connection.execute(
            "SELECT COUNT(*) FROM entries"
        ).fetchone()[0] == 1

        verify_integrity(connection)


@pytest.mark.parametrize("workers", [2, 4, 8, 16])
def test_concurrent_writer_rollback_isolation(
    writer_database,
    workers
):

    def worker(index):

        with closing(db(writer_database)) as connection:

            try:

                with write_transaction(connection):

                    connection.execute(
                        "UPDATE counter SET value=value+1"
                    )

                    connection.execute(
                        "INSERT INTO entries(name) VALUES(?)",
                        ("writer-" + str(index),)
                    )

                    if index % 2 == 0:
                        raise ValueError("rollback probe")

            except ValueError as error:

                assert str(error) == "rollback probe"
                assert not connection.in_transaction

                return "rolled_back"

            return "committed"

    results = run_workers(workers, worker)

    assert results.count("committed") == workers // 2
    assert results.count("rolled_back") == workers // 2

    with db(writer_database) as connection:

        assert read_counter(connection) == workers // 2

        rows = connection.execute(
            "SELECT name FROM entries"
        ).fetchall()

        assert {row[0] for row in rows} == {
            "writer-" + str(index)
            for index in range(workers)
            if index % 2 != 0
        }

        verify_integrity(connection)


@pytest.mark.parametrize("workers", [2, 4, 8, 16])
def test_concurrent_foreign_key_atomicity(
    writer_database,
    workers
):

    def worker(index):

        with closing(db(writer_database)) as connection:

            try:

                with write_transaction(connection):

                    parent = connection.execute(
                        "INSERT INTO entries(name) VALUES(?)",
                        ("parent-" + str(index),)
                    ).lastrowid

                    connection.execute(
                        "INSERT INTO child_entries(parent_id) "
                        "VALUES(?)",
                        (parent if index % 2 else -1,)
                    )

            except sqlite3.IntegrityError:

                assert index % 2 == 0
                assert not connection.in_transaction

                return "rejected"

            return "committed"

    results = run_workers(workers, worker)

    assert results.count("committed") == workers // 2
    assert results.count("rejected") == workers // 2

    with db(writer_database) as connection:

        for table in ("entries", "child_entries"):

            assert connection.execute(
                "SELECT COUNT(*) FROM " + table
            ).fetchone()[0] == workers // 2

        verify_integrity(connection)


def test_write_rejects_query_only_connection(
    writer_database
):

    with closing(db(writer_database)) as connection:

        connection.execute("PRAGMA query_only=ON")

        with pytest.raises(UnsafeConnectionStateError):

            with write_transaction(connection):
                pytest.fail("Write body executed")

        assert not connection.in_transaction

        assert connection.execute(
            "PRAGMA query_only"
        ).fetchone()[0] == 1

        connection.execute("PRAGMA query_only=OFF")

        with write_transaction(connection):

            connection.execute(
                "UPDATE counter SET value=1"
            )

        assert read_counter(connection) == 1


def test_write_rejects_active_read_transaction(
    writer_database
):

    with closing(db(writer_database)) as connection:

        with read_transaction(connection):

            with pytest.raises(ActiveTransactionError):

                with write_transaction(connection):
                    pytest.fail("Nested write executed")

            assert connection.in_transaction
            assert read_counter(connection) == 0

        assert not connection.in_transaction


def test_write_rejects_nested_write_transaction(
    writer_database
):

    with closing(db(writer_database)) as connection:

        with write_transaction(connection):

            connection.execute(
                "UPDATE counter SET value=1"
            )

            with pytest.raises(ActiveTransactionError):

                with write_transaction(connection):
                    pytest.fail("Nested write executed")

            assert connection.in_transaction
            assert read_counter(connection) == 1

        assert read_counter(connection) == 1


@pytest.mark.parametrize("workers", [2, 4, 8, 16])
def test_concurrent_writer_connection_cleanup(
    writer_database,
    workers
):

    def worker(index):

        with db(writer_database) as connection:

            with write_transaction(connection):

                connection.execute(
                    "INSERT INTO entries(name) VALUES(?)",
                    ("cleanup-" + str(index),)
                )

        # Verify closure inside the owning thread.
        with pytest.raises(
            sqlite3.ProgrammingError,
            match="closed"
        ):
            connection.execute("SELECT 1")

        return index

    assert sorted(
        run_workers(workers, worker)
    ) == list(range(workers))

    renamed = writer_database.with_suffix(".renamed")

    writer_database.rename(renamed)
    renamed.rename(writer_database)

    with db(writer_database) as connection:

        assert connection.execute(
            "SELECT COUNT(*) FROM entries"
        ).fetchone()[0] == workers

        verify_integrity(connection)
