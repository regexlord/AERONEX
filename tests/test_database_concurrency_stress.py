"""Mixed read/write concurrency stress regression."""

import math
from backend.database.provider import sqlite3
import statistics
import threading
import time

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from backend.database.db import db
from backend.database.errors import classify_database_error
from backend.database.transactions import (
    read_transaction,
    write_transaction
)


pytestmark = [
    pytest.mark.integration,
    pytest.mark.performance
]

ITERATIONS = 10
WAIT_SECONDS = 120


@pytest.fixture
def stress_database(tmp_path):

    path = tmp_path / "stress.db"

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
            "CREATE TABLE events ("
            "id INTEGER PRIMARY KEY, "
            "worker INTEGER NOT NULL, "
            "sequence INTEGER NOT NULL, "
            "UNIQUE(worker, sequence))"
        )

        connection.execute(
            "CREATE TABLE event_details ("
            "id INTEGER PRIMARY KEY, "
            "event_id INTEGER NOT NULL UNIQUE "
            "REFERENCES events(id))"
        )

    return path


def percentile(values, fraction):

    ordered = sorted(values)

    index = max(
        0,
        math.ceil(len(ordered) * fraction) - 1
    )

    return ordered[index]


def report_latency(label, values):

    if not values:
        return

    print(
        label,
        "| Count:", len(values),
        "| Mean ms:", round(statistics.mean(values), 3),
        "| P50 ms:", round(percentile(values, 0.50), 3),
        "| P95 ms:", round(percentile(values, 0.95), 3),
        "| P99 ms:", round(percentile(values, 0.99), 3),
        "| Max ms:", round(max(values), 3)
    )


def execute_workload(
    database,
    readers,
    writers,
    inject_rollbacks=False
):

    total = readers + writers

    barrier = threading.Barrier(total + 1)

    def worker(index):

        is_writer = index >= readers

        durations = []
        errors = []
        committed = 0
        rolled_back = 0
        completed_reads = 0

        class RollbackProbe(Exception):
            pass

        try:

            with closing(db(database)) as connection:

                barrier.wait(timeout=WAIT_SECONDS)

                for sequence in range(ITERATIONS):

                    started = time.perf_counter()

                    try:

                        if is_writer:

                            with write_transaction(connection):

                                connection.execute(
                                    "UPDATE counter "
                                    "SET value=value+1"
                                )

                                event_id = connection.execute(
                                    "INSERT INTO events"
                                    "(worker, sequence) "
                                    "VALUES (?,?)",
                                    (index, sequence)
                                ).lastrowid

                                connection.execute(
                                    "INSERT INTO event_details"
                                    "(event_id) VALUES (?)",
                                    (event_id,)
                                )

                                if (
                                    inject_rollbacks
                                    and sequence % 2 == 0
                                ):
                                    raise RollbackProbe()

                            committed += 1

                        else:

                            with read_transaction(connection):

                                value = connection.execute(
                                    "SELECT value FROM counter"
                                ).fetchone()[0]

                                events = connection.execute(
                                    "SELECT COUNT(*) FROM events"
                                ).fetchone()[0]

                                details = connection.execute(
                                    "SELECT COUNT(*) "
                                    "FROM event_details"
                                ).fetchone()[0]

                                assert value == events == details

                            completed_reads += 1

                    except RollbackProbe:

                        rolled_back += 1

                    except sqlite3.Error as error:

                        errors.append(
                            classify_database_error(error).as_dict()
                        )

                    finally:

                        durations.append(
                            (time.perf_counter() - started)
                            * 1000
                        )

                    assert not connection.in_transaction

        except BaseException:

            barrier.abort()
            raise

        return {
            "writer": is_writer,
            "durations": durations,
            "errors": errors,
            "committed": committed,
            "rolled_back": rolled_back,
            "reads": completed_reads
        }

    with ThreadPoolExecutor(max_workers=total) as executor:

        futures = [
            executor.submit(worker, index)
            for index in range(total)
        ]

        started = time.perf_counter()

        barrier.wait(timeout=WAIT_SECONDS)

        results = [
            future.result(timeout=WAIT_SECONDS)
            for future in futures
        ]

        elapsed = time.perf_counter() - started

    errors = [
        error
        for result in results
        for error in result["errors"]
    ]

    committed = sum(
        result["committed"] for result in results
    )

    rolled_back = sum(
        result["rolled_back"] for result in results
    )

    completed_reads = sum(
        result["reads"] for result in results
    )

    read_times = [
        duration
        for result in results
        if not result["writer"]
        for duration in result["durations"]
    ]

    write_times = [
        duration
        for result in results
        if result["writer"]
        for duration in result["durations"]
    ]

    attempted = len(read_times) + len(write_times)

    print("\n" + "-" * 70)
    print("Readers:", readers, "| Writers:", writers)
    print("Total workers:", total)
    print("Rollback injection:", inject_rollbacks)
    print("Attempted transactions:", attempted)
    print("Completed reads:", completed_reads)
    print("Committed writes:", committed)
    print("Intentional rollbacks:", rolled_back)
    print("Unexpected database errors:", len(errors))
    print(
        "Contention errors:",
        sum(error["is_contention"] for error in errors)
    )
    print("Elapsed seconds:", round(elapsed, 3))
    print(
        "Attempted transactions/sec:",
        round(attempted / elapsed, 2)
    )
    print(
        "Successful transactions/sec:",
        round(
            (completed_reads + committed) / elapsed,
            2
        )
    )

    report_latency("READ", read_times)
    report_latency("WRITE", write_times)

    assert not errors, errors

    expected_rollbacks = (
        writers * ((ITERATIONS + 1) // 2)
        if inject_rollbacks else 0
    )

    expected_commits = (
        writers * ITERATIONS - expected_rollbacks
    )

    assert completed_reads == readers * ITERATIONS
    assert rolled_back == expected_rollbacks
    assert committed == expected_commits
    assert attempted == total * ITERATIONS

    with db(database) as connection:

        assert connection.execute(
            "SELECT value FROM counter"
        ).fetchone()[0] == expected_commits

        assert connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0] == expected_commits

        assert connection.execute(
            "SELECT COUNT(*) FROM event_details"
        ).fetchone()[0] == expected_commits

        actual_events = {
            tuple(row)
            for row in connection.execute(
                "SELECT worker, sequence FROM events"
            )
        }

        expected_events = {
            (index, sequence)
            for index in range(readers, total)
            for sequence in range(ITERATIONS)
            if not inject_rollbacks or sequence % 2 != 0
        }

        assert actual_events == expected_events

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []

    renamed = database.with_suffix(".renamed")
    database.rename(renamed)
    renamed.rename(database)

    for suffix in ("-wal", "-shm", "-journal"):

        assert not database.with_name(
            database.name + suffix
        ).exists()

    print("Snapshot consistency: PASS")
    print("Transaction accounting: PASS")
    print("Database integrity: PASS")
    print("Foreign key integrity: PASS")
    print("Connection cleanup: PASS")


@pytest.mark.parametrize(
    "readers,writers",
    [
        (4, 4),
        (8, 8),
        (16, 16),
        (32, 32),
        (48, 16),
        (16, 48)
    ]
)
def test_mixed_concurrency_stress(
    stress_database,
    readers,
    writers
):

    execute_workload(
        stress_database,
        readers,
        writers
    )


@pytest.mark.parametrize(
    "readers,writers",
    [
        (8, 8),
        (16, 16),
        (32, 32)
    ]
)
def test_mixed_concurrency_rollback_stress(
    stress_database,
    readers,
    writers
):

    execute_workload(
        stress_database,
        readers,
        writers,
        inject_rollbacks=True
    )
