from pathlib import Path
from backend.database.provider import sqlite3
import threading

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from backend.database.db import db

from backend.database.transactions import (
    read_snapshot,
    read_transaction,
    write_transaction
)


WAIT_SECONDS = 10

pytestmark = pytest.mark.integration


@pytest.fixture
def reader_database(tmp_path):

    path = tmp_path / "concurrent_readers.db"

    with db(path) as connection:

        assert connection.execute(
            "PRAGMA journal_mode"
        ).fetchone()[0].lower() == "delete"

        connection.execute("""
            CREATE TABLE reader_probe (
                id INTEGER PRIMARY KEY,
                value TEXT NOT NULL,
                version INTEGER NOT NULL
            )
        """)

        connection.execute("""
            INSERT INTO reader_probe
            VALUES (1, 'initial', 1)
        """)

    return path


def read_probe(connection):

    row = connection.execute("""
        SELECT value, version
        FROM reader_probe
        WHERE id=1
    """).fetchone()

    return tuple(row)


def query_only(connection):

    return connection.execute(
        "PRAGMA query_only"
    ).fetchone()[0]


def wait_for(event, description):

    if not event.wait(WAIT_SECONDS):

        raise AssertionError(
            "Synchronization timeout: "
            + description
        )


def test_reader_database_is_file_backed(
    reader_database
):

    assert reader_database.is_file()

    with db(reader_database) as connection:

        assert read_probe(connection) == (
            "initial", 1
        )


def test_reader_database_uses_delete_journal(
    reader_database
):

    with db(reader_database) as connection:

        mode = connection.execute(
            "PRAGMA journal_mode"
        ).fetchone()[0]

        assert mode.lower() == "delete"


def test_reader_database_integrity(
    reader_database
):

    with db(reader_database) as connection:

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert not connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()


def test_reader_connections_are_independent(
    reader_database
):

    with db(reader_database) as first:

        with db(reader_database) as second:

            assert first is not second

            first.execute("PRAGMA query_only=ON")

            assert query_only(first) == 1
            assert query_only(second) == 0


def test_reader_connection_configuration(
    reader_database
):

    with db(reader_database) as connection:

        expected = {
            "foreign_keys": 1,
            "recursive_triggers": 1,
            "busy_timeout": 15000,
            "read_uncommitted": 0,
            "synchronous": 2
        }

        for name, value in expected.items():

            actual = connection.execute(
                "PRAGMA " + name
            ).fetchone()[0]

            assert actual == value


def test_reader_worker_owns_connection(
    reader_database
):

    main_thread = threading.get_ident()

    def worker():

        with db(reader_database) as connection:

            with read_transaction(connection):

                assert connection.in_transaction
                assert query_only(connection) == 1

                return (
                    threading.get_ident(),
                    read_probe(connection)
                )

    with ThreadPoolExecutor(
        max_workers=1
    ) as executor:

        future = executor.submit(worker)

        thread_id, result = future.result(
            timeout=WAIT_SECONDS
        )

    assert thread_id != main_thread
    assert result == ("initial", 1)


def test_two_workers_use_independent_connections(
    reader_database
):

    barrier = threading.Barrier(
        2,
        timeout=WAIT_SECONDS
    )

    def worker():

        with db(reader_database) as connection:

            with read_snapshot(connection):

                barrier.wait()

                assert connection.in_transaction
                assert query_only(connection) == 1

                result = (
                    threading.get_ident(),
                    id(connection),
                    read_probe(connection)
                )

                barrier.wait()

                return result

    with ThreadPoolExecutor(
        max_workers=2
    ) as executor:

        first = executor.submit(worker)
        second = executor.submit(worker)

        a = first.result(timeout=WAIT_SECONDS)
        b = second.result(timeout=WAIT_SECONDS)

    assert a[0] != b[0]
    assert a[1] != b[1]
    assert a[2] == b[2] == ("initial", 1)


def test_reader_snapshot_releases_connection(
    reader_database
):

    with closing(db(reader_database)) as connection:

        with read_snapshot(connection):

            assert read_probe(connection) == (
                "initial", 1
            )

        assert not connection.in_transaction
        assert query_only(connection) == 0

        with write_transaction(connection):

            connection.execute("""
                UPDATE reader_probe
                SET value='updated', version=2
                WHERE id=1
            """)

        assert read_probe(connection) == (
            "updated", 2
        )


def test_reader_database_handles_are_released(
    reader_database
):

    with db(reader_database) as connection:

        with read_snapshot(connection):

            assert read_probe(connection) == (
                "initial", 1
            )

    renamed = reader_database.with_suffix(
        ".verified"
    )

    reader_database.rename(renamed)

    try:

        assert renamed.is_file()

    finally:

        renamed.rename(reader_database)



# ============================================================
# READ-ONLY AND SNAPSHOT CONTRACT TESTS
# Phase 11.3.5.4.4.2
# ============================================================


@pytest.mark.parametrize(
    "manager",
    [read_transaction, read_snapshot]
)
@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO reader_probe VALUES (2, 'new', 2)",
        "UPDATE reader_probe SET version=2 WHERE id=1",
        "DELETE FROM reader_probe WHERE id=1",
        "CREATE TABLE forbidden_table (id INTEGER)",
        "DROP TABLE reader_probe",
        "ALTER TABLE reader_probe ADD COLUMN forbidden TEXT",
        "CREATE INDEX forbidden_index ON reader_probe(version)"
    ]
)
def test_read_contract_rejects_mutation(
    reader_database,
    manager,
    statement
):

    with db(reader_database) as connection:

        with manager(connection):

            assert connection.in_transaction
            assert query_only(connection) == 1

            with pytest.raises(
                sqlite3.OperationalError,
                match="readonly"
            ):

                connection.execute(statement)

            assert read_probe(connection) == (
                "initial", 1
            )

        assert not connection.in_transaction
        assert query_only(connection) == 0


@pytest.mark.parametrize(
    "manager",
    [read_transaction, read_snapshot]
)
def test_read_contract_restores_existing_query_only(
    reader_database,
    manager
):

    with db(reader_database) as connection:

        connection.execute(
            "PRAGMA query_only=ON"
        )

        with manager(connection):

            assert query_only(connection) == 1
            assert connection.in_transaction

            assert read_probe(connection) == (
                "initial", 1
            )

        assert not connection.in_transaction
        assert query_only(connection) == 1


@pytest.mark.parametrize(
    "manager",
    [read_transaction, read_snapshot]
)
@pytest.mark.parametrize(
    "previous_state",
    [0, 1]
)
def test_read_contract_exception_restores_state(
    reader_database,
    manager,
    previous_state
):

    class ReaderProbeError(Exception):
        pass

    with db(reader_database) as connection:

        connection.execute(
            "PRAGMA query_only="
            + str(previous_state)
        )

        with pytest.raises(
            ReaderProbeError,
            match="intentional reader failure"
        ):

            with manager(connection):

                assert connection.in_transaction
                assert query_only(connection) == 1

                raise ReaderProbeError(
                    "intentional reader failure"
                )

        assert not connection.in_transaction

        assert query_only(connection) == previous_state

        assert read_probe(connection) == (
            "initial", 1
        )


def test_snapshot_nested_read_reuses_transaction(
    reader_database
):

    with db(reader_database) as connection:

        with read_transaction(connection):

            with read_snapshot(connection) as first:

                with read_snapshot(connection) as second:

                    assert first is connection
                    assert second is connection
                    assert connection.in_transaction
                    assert query_only(connection) == 1

                    assert read_probe(connection) == (
                        "initial", 1
                    )

                assert connection.in_transaction

            assert connection.in_transaction
            assert query_only(connection) == 1

        assert not connection.in_transaction
        assert query_only(connection) == 0


def test_snapshot_reuses_uncommitted_write(
    reader_database
):

    with db(reader_database) as connection:

        with write_transaction(connection):

            connection.execute("""
                UPDATE reader_probe
                SET value='pending', version=2
                WHERE id=1
            """)

            with read_snapshot(connection) as active:

                assert active is connection
                assert connection.in_transaction
                assert query_only(connection) == 0

                assert read_probe(connection) == (
                    "pending", 2
                )

            assert connection.in_transaction

        assert not connection.in_transaction

    with db(reader_database) as verification:

        assert read_probe(verification) == (
            "pending", 2
        )


def test_snapshot_borrowed_exception_does_not_rollback(
    reader_database
):

    class SnapshotProbeError(Exception):
        pass

    with db(reader_database) as connection:

        with write_transaction(connection):

            connection.execute("""
                UPDATE reader_probe
                SET value='pending', version=2
                WHERE id=1
            """)

            with pytest.raises(SnapshotProbeError):

                with read_snapshot(connection):

                    raise SnapshotProbeError()

            assert connection.in_transaction
            assert query_only(connection) == 0

            assert read_probe(connection) == (
                "pending", 2
            )

    with db(reader_database) as verification:

        assert read_probe(verification) == (
            "pending", 2
        )


def test_snapshot_outer_transaction_can_rollback(
    reader_database
):

    class OuterRollbackProbe(Exception):
        pass

    with db(reader_database) as connection:

        with pytest.raises(OuterRollbackProbe):

            with write_transaction(connection):

                connection.execute("""
                    UPDATE reader_probe
                    SET value='pending', version=2
                    WHERE id=1
                """)

                with read_snapshot(connection):

                    assert read_probe(connection) == (
                        "pending", 2
                    )

                raise OuterRollbackProbe()

        assert not connection.in_transaction

        assert read_probe(connection) == (
            "initial", 1
        )


def test_snapshot_borrowed_read_exception_preserves_owner(
    reader_database
):

    class NestedReadProbe(Exception):
        pass

    with db(reader_database) as connection:

        with read_transaction(connection):

            with pytest.raises(NestedReadProbe):

                with read_snapshot(connection):

                    raise NestedReadProbe()

            assert connection.in_transaction
            assert query_only(connection) == 1

            assert read_probe(connection) == (
                "initial", 1
            )

        assert not connection.in_transaction
        assert query_only(connection) == 0


@pytest.mark.parametrize(
    "manager",
    [read_transaction, read_snapshot]
)
def test_read_contract_restores_write_capability(
    reader_database,
    manager
):

    with db(reader_database) as connection:

        with manager(connection):

            assert query_only(connection) == 1

        assert query_only(connection) == 0

        with write_transaction(connection):

            connection.execute("""
                UPDATE reader_probe
                SET value='restored', version=2
                WHERE id=1
            """)

    with db(reader_database) as verification:

        assert read_probe(verification) == (
            "restored", 2
        )


@pytest.mark.parametrize(
    "manager",
    [read_transaction, read_snapshot]
)
def test_read_contract_query_only_is_connection_local(
    reader_database,
    manager
):

    with db(reader_database) as first:

        with db(reader_database) as second:

            with manager(first):

                assert query_only(first) == 1
                assert query_only(second) == 0

                assert first.in_transaction
                assert not second.in_transaction

                assert read_probe(first) == (
                    "initial", 1
                )

            assert query_only(first) == 0
            assert query_only(second) == 0


def test_snapshot_exception_releases_database_handle(
    reader_database
):

    class HandleProbeError(Exception):
        pass

    with pytest.raises(HandleProbeError):

        with db(reader_database) as connection:

            with read_snapshot(connection):

                read_probe(connection)

                raise HandleProbeError()

    renamed = reader_database.with_suffix(
        ".contract_verified"
    )

    reader_database.rename(renamed)

    try:

        assert renamed.is_file()

    finally:

        renamed.rename(reader_database)


def test_snapshot_does_not_persist_query_only(
    reader_database
):

    with db(reader_database) as connection:

        with read_snapshot(connection):

            assert query_only(connection) == 1

    with db(reader_database) as reopened:

        assert query_only(reopened) == 0
        assert not reopened.in_transaction

        assert read_probe(reopened) == (
            "initial", 1
        )



# ============================================================
# SIMULTANEOUS READER TESTS
# Phase 11.3.5.4.4.3
# ============================================================


@pytest.mark.parametrize(
    "reader_count",
    [2, 4, 8, 16]
)
@pytest.mark.parametrize(
    "manager",
    [read_transaction, read_snapshot]
)
def test_simultaneous_readers_share_database(
    reader_database,
    reader_count,
    manager
):

    barrier = threading.Barrier(
        reader_count,
        timeout=WAIT_SECONDS
    )

    def worker():

        with db(reader_database) as connection:

            with manager(connection):

                assert connection.in_transaction
                assert query_only(connection) == 1

                first = read_probe(connection)

                barrier.wait()

                second = read_probe(connection)

                result = (
                    threading.get_ident(),
                    id(connection),
                    first,
                    second
                )

                barrier.wait()

            assert not connection.in_transaction
            assert query_only(connection) == 0

            return result

    with ThreadPoolExecutor(
        max_workers=reader_count
    ) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(reader_count)
        ]

        results = [
            future.result(timeout=WAIT_SECONDS * 3)
            for future in futures
        ]

    assert len(results) == reader_count

    assert len({
        item[0] for item in results
    }) == reader_count

    assert len({
        item[1] for item in results
    }) == reader_count

    for _, _, first, second in results:

        assert first == ("initial", 1)
        assert second == first


@pytest.mark.parametrize(
    "reader_count",
    [2, 4, 8]
)
def test_simultaneous_repeated_snapshots(
    reader_database,
    reader_count
):

    rounds = 10

    barrier = threading.Barrier(
        reader_count,
        timeout=WAIT_SECONDS
    )

    def worker():

        observations = []

        with db(reader_database) as connection:

            for _ in range(rounds):

                with read_snapshot(connection):

                    assert connection.in_transaction
                    assert query_only(connection) == 1

                    observations.append(
                        read_probe(connection)
                    )

                    barrier.wait()

                assert not connection.in_transaction
                assert query_only(connection) == 0

                barrier.wait()

        return observations

    with ThreadPoolExecutor(
        max_workers=reader_count
    ) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(reader_count)
        ]

        results = [
            future.result(timeout=WAIT_SECONDS * 4)
            for future in futures
        ]

    assert len(results) == reader_count

    assert sum(
        len(result) for result in results
    ) == reader_count * rounds

    for result in results:

        assert result == [
            ("initial", 1)
        ] * rounds


@pytest.mark.parametrize(
    "reader_count",
    [2, 4, 8]
)
def test_simultaneous_reader_exception_isolation(
    reader_database,
    reader_count
):

    barrier = threading.Barrier(
        reader_count,
        timeout=WAIT_SECONDS
    )

    failed_reader_finished = threading.Event()

    class ReaderFailure(Exception):
        pass

    def worker(index):

        with db(reader_database) as connection:

            if index == 0:

                try:

                    with pytest.raises(ReaderFailure):

                        with read_snapshot(connection):

                            assert read_probe(connection) == (
                                "initial", 1
                            )

                            barrier.wait()

                            raise ReaderFailure()

                    assert not connection.in_transaction
                    assert query_only(connection) == 0

                    return "EXPECTED_FAILURE"

                finally:

                    failed_reader_finished.set()

            with read_snapshot(connection):

                before = read_probe(connection)

                barrier.wait()

                wait_for(
                    failed_reader_finished,
                    "failed reader cleanup"
                )

                assert connection.in_transaction
                assert query_only(connection) == 1

                after = read_probe(connection)

                assert before == after

            assert not connection.in_transaction
            assert query_only(connection) == 0

            return after

    with ThreadPoolExecutor(
        max_workers=reader_count
    ) as executor:

        futures = [
            executor.submit(worker, index)
            for index in range(reader_count)
        ]

        results = [
            future.result(timeout=WAIT_SECONDS * 3)
            for future in futures
        ]

    assert results[0] == "EXPECTED_FAILURE"

    assert results[1:] == [
        ("initial", 1)
    ] * (reader_count - 1)


@pytest.mark.parametrize(
    "reader_count",
    [2, 4, 8]
)
def test_simultaneous_mixed_read_managers(
    reader_database,
    reader_count
):

    barrier = threading.Barrier(
        reader_count,
        timeout=WAIT_SECONDS
    )

    def worker(index):

        manager = (
            read_transaction
            if index % 2 == 0
            else read_snapshot
        )

        with db(reader_database) as connection:

            with manager(connection):

                assert connection.in_transaction
                assert query_only(connection) == 1

                first = read_probe(connection)

                with read_snapshot(connection):

                    barrier.wait()

                    assert connection.in_transaction
                    assert query_only(connection) == 1

                    second = read_probe(connection)

                    barrier.wait()

                assert connection.in_transaction

            assert not connection.in_transaction
            assert query_only(connection) == 0

            return (
                manager.__name__,
                first,
                second
            )

    with ThreadPoolExecutor(
        max_workers=reader_count
    ) as executor:

        futures = [
            executor.submit(worker, index)
            for index in range(reader_count)
        ]

        results = [
            future.result(timeout=WAIT_SECONDS * 3)
            for future in futures
        ]

    assert {
        result[0] for result in results
    } == {
        "read_transaction",
        "read_snapshot"
    }

    for _, first, second in results:

        assert first == second == (
            "initial", 1
        )


@pytest.mark.parametrize(
    "reader_count",
    [2, 4, 8]
)
def test_writer_succeeds_after_readers_finish(
    reader_database,
    reader_count
):

    barrier = threading.Barrier(
        reader_count,
        timeout=WAIT_SECONDS
    )

    def worker():

        with db(reader_database) as connection:

            with read_snapshot(connection):

                result = read_probe(connection)

                barrier.wait()

                assert connection.in_transaction

                barrier.wait()

            return result

    with ThreadPoolExecutor(
        max_workers=reader_count
    ) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(reader_count)
        ]

        results = [
            future.result(timeout=WAIT_SECONDS * 3)
            for future in futures
        ]

    assert results == [
        ("initial", 1)
    ] * reader_count

    with db(reader_database) as writer:

        writer.execute("PRAGMA busy_timeout=0")

        with write_transaction(writer):

            writer.execute("""
                UPDATE reader_probe
                SET value='after_readers', version=2
                WHERE id=1
            """)

    with db(reader_database) as verification:

        with read_snapshot(verification):

            assert read_probe(verification) == (
                "after_readers", 2
            )

        assert verification.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"


def test_simultaneous_reader_handles_are_released(
    reader_database
):

    reader_count = 8

    barrier = threading.Barrier(
        reader_count,
        timeout=WAIT_SECONDS
    )

    def worker():

        with db(reader_database) as connection:

            with read_snapshot(connection):

                result = read_probe(connection)

                barrier.wait()

                return result

    with ThreadPoolExecutor(
        max_workers=reader_count
    ) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(reader_count)
        ]

        results = [
            future.result(timeout=WAIT_SECONDS * 3)
            for future in futures
        ]

    assert results == [
        ("initial", 1)
    ] * reader_count

    for suffix in ("-wal", "-shm", "-journal"):

        assert not Path(
            str(reader_database) + suffix
        ).exists()

    renamed = reader_database.with_suffix(
        ".simultaneous_verified"
    )

    reader_database.rename(renamed)

    try:

        assert renamed.is_file()

    finally:

        renamed.rename(reader_database)

    with db(reader_database) as verification:

        assert read_probe(verification) == (
            "initial", 1
        )

        assert verification.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"



# ============================================================
# READER-WRITER SNAPSHOT ISOLATION
# Phase 11.3.5.4.4.4
# ============================================================


@pytest.mark.parametrize(
    "manager",
    [read_transaction, read_snapshot]
)
def test_reader_cannot_see_uncommitted_writer(
    reader_database,
    manager
):

    with db(reader_database) as writer:

        with db(reader_database) as reader:

            with write_transaction(writer):

                writer.execute("""
                    UPDATE reader_probe
                    SET value='pending', version=2
                    WHERE id=1
                """)

                assert read_probe(writer) == (
                    "pending", 2
                )

                with manager(reader):

                    assert read_probe(reader) == (
                        "initial", 1
                    )

                    assert query_only(reader) == 1

                assert not reader.in_transaction

            with manager(reader):

                assert read_probe(reader) == (
                    "pending", 2
                )


@pytest.mark.parametrize(
    "manager",
    [read_transaction, read_snapshot]
)
def test_active_reader_blocks_writer_commit(
    reader_database,
    manager
):

    with db(reader_database) as reader:

        with db(reader_database) as writer:

            writer.execute("PRAGMA busy_timeout=0")

            with manager(reader):

                assert read_probe(reader) == (
                    "initial", 1
                )

                writer.execute("BEGIN IMMEDIATE")

                try:

                    writer.execute("""
                        UPDATE reader_probe
                        SET value='pending', version=2
                        WHERE id=1
                    """)

                    assert read_probe(writer) == (
                        "pending", 2
                    )

                    with pytest.raises(
                        sqlite3.OperationalError,
                        match="locked"
                    ):

                        writer.commit()

                    assert writer.in_transaction

                    assert read_probe(reader) == (
                        "initial", 1
                    )

                finally:

                    writer.rollback()

            assert not writer.in_transaction

            with manager(reader):

                assert read_probe(reader) == (
                    "initial", 1
                )


@pytest.mark.parametrize(
    "reader_count",
    [1, 2, 4]
)
def test_writer_commits_after_active_readers_exit(
    reader_database,
    reader_count
):

    ready = threading.Barrier(
        reader_count + 1,
        timeout=WAIT_SECONDS
    )

    release_readers = threading.Event()

    def reader_worker():

        with db(reader_database) as connection:

            with read_snapshot(connection):

                before = read_probe(connection)

                ready.wait()

                wait_for(
                    release_readers,
                    "reader release"
                )

                after = read_probe(connection)

                assert before == after

            assert not connection.in_transaction
            assert query_only(connection) == 0

            return before, after

    with ThreadPoolExecutor(
        max_workers=reader_count
    ) as executor:

        futures = [
            executor.submit(reader_worker)
            for _ in range(reader_count)
        ]

        with db(reader_database) as writer:

            writer.execute("PRAGMA busy_timeout=0")

            try:

                ready.wait()

                writer.execute("BEGIN IMMEDIATE")

                writer.execute("""
                    UPDATE reader_probe
                    SET value='committed', version=2
                    WHERE id=1
                """)

                with pytest.raises(
                    sqlite3.OperationalError,
                    match="locked"
                ):

                    writer.commit()

                assert writer.in_transaction

                release_readers.set()

                results = [
                    future.result(
                        timeout=WAIT_SECONDS * 2
                    )
                    for future in futures
                ]

                for before, after in results:

                    assert before == after == (
                        "initial", 1
                    )

                writer.commit()

                assert not writer.in_transaction

            finally:

                release_readers.set()

                if writer.in_transaction:

                    writer.rollback()

    with db(reader_database) as verification:

        with read_snapshot(verification):

            assert read_probe(verification) == (
                "committed", 2
            )


@pytest.mark.parametrize(
    "manager",
    [read_transaction, read_snapshot]
)
def test_writer_rollback_preserves_reader_snapshot(
    reader_database,
    manager
):

    class WriterRollbackProbe(Exception):
        pass

    with db(reader_database) as reader:

        with db(reader_database) as writer:

            with manager(reader):

                before = read_probe(reader)

                with pytest.raises(WriterRollbackProbe):

                    with write_transaction(writer):

                        writer.execute("""
                            UPDATE reader_probe
                            SET value='discarded', version=2
                            WHERE id=1
                        """)

                        assert read_probe(writer) == (
                            "discarded", 2
                        )

                        assert read_probe(reader) == before

                        raise WriterRollbackProbe()

                assert not writer.in_transaction

                assert read_probe(reader) == before

            with manager(reader):

                assert read_probe(reader) == (
                    "initial", 1
                )


@pytest.mark.parametrize(
    "manager",
    [read_transaction, read_snapshot]
)
def test_managed_writer_failed_commit_rolls_back(
    reader_database,
    manager
):

    with db(reader_database) as reader:

        with db(reader_database) as writer:

            writer.execute("PRAGMA busy_timeout=0")

            with manager(reader):

                assert read_probe(reader) == (
                    "initial", 1
                )

                with pytest.raises(
                    sqlite3.OperationalError,
                    match="locked"
                ):

                    with write_transaction(writer):

                        writer.execute("""
                            UPDATE reader_probe
                            SET value='failed', version=2
                            WHERE id=1
                        """)

                        assert read_probe(writer) == (
                            "failed", 2
                        )

                assert not writer.in_transaction

                assert read_probe(reader) == (
                    "initial", 1
                )

            assert read_probe(writer) == (
                "initial", 1
            )

            with write_transaction(writer):

                writer.execute("""
                    UPDATE reader_probe
                    SET value='recovered', version=2
                    WHERE id=1
                """)

    with db(reader_database) as verification:

        assert read_probe(verification) == (
            "recovered", 2
        )

        assert verification.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"


@pytest.mark.parametrize(
    "reader_count",
    [2, 4, 8]
)
def test_multiple_readers_isolate_pending_writer(
    reader_database,
    reader_count
):

    ready = threading.Barrier(
        reader_count + 1,
        timeout=WAIT_SECONDS
    )

    pending_write = threading.Event()

    observations_complete = threading.Barrier(
        reader_count + 1,
        timeout=WAIT_SECONDS
    )

    rollback_complete = threading.Event()

    def worker():

        with db(reader_database) as reader:

            with read_snapshot(reader):

                first = read_probe(reader)

                ready.wait()

                wait_for(
                    pending_write,
                    "pending writer update"
                )

                second = read_probe(reader)

                observations_complete.wait()

                wait_for(
                    rollback_complete,
                    "writer rollback"
                )

                third = read_probe(reader)

                assert reader.in_transaction
                assert query_only(reader) == 1

            return first, second, third

    with ThreadPoolExecutor(
        max_workers=reader_count
    ) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(reader_count)
        ]

        with db(reader_database) as writer:

            writer.execute("PRAGMA busy_timeout=0")

            try:

                ready.wait()

                writer.execute("BEGIN IMMEDIATE")

                writer.execute("""
                    UPDATE reader_probe
                    SET value='pending', version=2
                    WHERE id=1
                """)

                assert read_probe(writer) == (
                    "pending", 2
                )

                pending_write.set()

                observations_complete.wait()

                writer.rollback()

                assert not writer.in_transaction

                rollback_complete.set()

                results = [
                    future.result(
                        timeout=WAIT_SECONDS * 2
                    )
                    for future in futures
                ]

            finally:

                if writer.in_transaction:

                    writer.rollback()

                pending_write.set()
                rollback_complete.set()

                ready.abort()
                observations_complete.abort()

    for first, second, third in results:

        assert first == second == third == (
            "initial", 1
        )

    with db(reader_database) as verification:

        assert read_probe(verification) == (
            "initial", 1
        )

        assert verification.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert not verification.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    for suffix in ("-wal", "-shm", "-journal"):

        assert not Path(
            str(reader_database) + suffix
        ).exists()
