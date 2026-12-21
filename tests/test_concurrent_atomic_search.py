"""File-backed concurrent search and permission revocation."""

from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event

import pytest

from test_batch_authorization_v9 import (
    candidate,
    grant,
    stamp,
)

from backend.database.provider import sqlite3

from backend.permissions.model import (
    PermissionOrigin,
)

from backend.permissions.permission_lifecycle import (
    table_names,
)

from backend.documents.atomic_search_navigation import (
    atomic_search_with_navigation,
    AtomicSearchError,
)

ORIGINS = tuple(PermissionOrigin)

JOURNAL_MODES = (
    "DELETE",
    "WAL",
)

TIMEOUT = 30


@contextmanager
def connect(path, recursive):

    c = sqlite3.connect(
        str(path),
        timeout=15,
    )

    try:

        c.execute("PRAGMA foreign_keys=ON")

        c.execute(
            f"PRAGMA recursive_triggers={int(recursive)}"
        )

        c.execute("PRAGMA busy_timeout=15000")

        assert c.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] == 1

        yield c

    finally:

        if c.in_transaction:
            c.rollback()

        c.close()


def prepare_database(
    candidate,
    tmp_path,
    journal,
    origin,
    *,
    two_grants=False,
):

    c, admin, viewer, limited, now = candidate

    permission_id = grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    if two_grants:

        grant(
            candidate,
            origin,
            "record",
            "10",
            "ALLOW",
        )

    recursive = c.execute(
        "PRAGMA recursive_triggers"
    ).fetchone()[0]

    c.commit()

    path = tmp_path / "concurrent_search.db"

    with connect(path, recursive) as target:

        c.backup(target)

        actual = target.execute(
            f"PRAGMA journal_mode={journal}"
        ).fetchone()[0]

        assert actual.upper() == journal

        assert target.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert target.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []

    return {
        "path": path,
        "recursive": recursive,
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
        "now": now,
        "origin": origin,
        "permission_id": permission_id,
    }


def read_search(
    data,
    *,
    role="limited",
    query="",
    offset=0,
    limit=50,
):

    with connect(
        data["path"],
        data["recursive"],
    ) as c:

        c.execute("PRAGMA query_only=ON")
        c.execute("BEGIN")

        result = atomic_search_with_navigation(
            c,
            data[role],
            query,
            offset=offset,
            limit=limit,
            now=data["now"],
        )

        c.commit()

        assert not c.in_transaction

        return result


def revoke_on_connection(c, data):

    _, table = table_names(
        data["origin"]
    )

    c.execute(
        f"""
        INSERT INTO main.{table}
        (permission_id,revoked_by,revoked_at,reason)
        VALUES (?,?,?,?)
        """,
        (
            data["permission_id"],
            data["admin"],
            stamp(data["now"]),
            "Concurrent search revocation test",
        ),
    )


def commit_revocation(data):

    with connect(
        data["path"],
        data["recursive"],
    ) as c:

        c.execute("BEGIN IMMEDIATE")

        revoke_on_connection(c, data)

        c.commit()

        assert not c.in_transaction


def assert_integrity(data):

    with connect(
        data["path"],
        data["recursive"],
    ) as c:

        assert c.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert c.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []

        assert c.execute(
            "SELECT COUNT(*) FROM main.records"
        ).fetchone()[0] == 10


def ids(result):

    return tuple(
        item.record_id
        for item in result.search.items
    )


def nav_ids(result):

    return {
        item.record_id
        for item in result.navigation
    }


def assert_empty(result):

    assert result.search.total == 0
    assert result.search.items == ()
    assert result.search.has_more is False
    assert result.navigation == ()


@pytest.mark.parametrize("journal", JOURNAL_MODES)
@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("workers", (2, 4, 8))
def test_parallel_authorized_search(
    candidate,
    tmp_path,
    journal,
    origin,
    workers,
):

    data = prepare_database(
        candidate,
        tmp_path,
        journal,
        origin,
    )

    expected = read_search(data)

    assert ids(expected) == (8,)
    assert nav_ids(expected) == {1, 3, 7}

    barrier = Barrier(workers)

    def worker():

        barrier.wait(timeout=TIMEOUT)

        return tuple(
            read_search(data)
            for _ in range(3)
        )

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(workers)
        ]

        for future in futures:

            results = future.result(
                timeout=TIMEOUT
            )

            assert len(results) == 3

            assert all(
                result == expected
                for result in results
            )

    assert_integrity(data)


@pytest.mark.parametrize("journal", JOURNAL_MODES)
@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("workers", (2, 4, 8))
def test_parallel_reads_after_committed_revocation(
    candidate,
    tmp_path,
    journal,
    origin,
    workers,
):

    data = prepare_database(
        candidate,
        tmp_path,
        journal,
        origin,
    )

    assert ids(read_search(data)) == (8,)

    committed = Event()

    def writer():

        commit_revocation(data)

        committed.set()

    def reader():

        assert committed.wait(
            timeout=TIMEOUT
        )

        return tuple(
            read_search(data)
            for _ in range(3)
        )

    with ThreadPoolExecutor(
        max_workers=workers + 1
    ) as executor:

        readers = [
            executor.submit(reader)
            for _ in range(workers)
        ]

        writer_future = executor.submit(writer)

        writer_future.result(
            timeout=TIMEOUT
        )

        for future in readers:

            for result in future.result(
                timeout=TIMEOUT
            ):

                assert_empty(result)

    assert_integrity(data)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("workers", (1, 2, 4))
def test_wal_snapshot_during_revocation(
    candidate,
    tmp_path,
    origin,
    workers,
):

    data = prepare_database(
        candidate,
        tmp_path,
        "WAL",
        origin,
    )

    expected = read_search(data)

    assert ids(expected) == (8,)

    established = Barrier(workers + 1)
    committed = Event()

    def reader():

        with connect(
            data["path"],
            data["recursive"],
        ) as c:

            c.execute("PRAGMA query_only=ON")
            c.execute("BEGIN")

            first = atomic_search_with_navigation(
                c,
                data["limited"],
                now=data["now"],
            )

            assert first == expected

            established.wait(
                timeout=TIMEOUT
            )

            assert committed.wait(
                timeout=TIMEOUT
            )

            second = atomic_search_with_navigation(
                c,
                data["limited"],
                now=data["now"],
            )

            assert second == first

            c.commit()

            assert not c.in_transaction

        fresh = read_search(data)

        assert_empty(fresh)

        return first, second, fresh

    def writer():

        established.wait(
            timeout=TIMEOUT
        )

        commit_revocation(data)

        committed.set()

    with ThreadPoolExecutor(
        max_workers=workers + 1
    ) as executor:

        readers = [
            executor.submit(reader)
            for _ in range(workers)
        ]

        writer_future = executor.submit(writer)

        writer_future.result(
            timeout=TIMEOUT
        )

        for future in readers:

            first, second, fresh = future.result(
                timeout=TIMEOUT
            )

            assert first == second == expected
            assert_empty(fresh)

    assert_integrity(data)


@pytest.mark.parametrize("origin", ORIGINS)
def test_delete_journal_reader_writer_coordination(
    candidate,
    tmp_path,
    origin,
):

    data = prepare_database(
        candidate,
        tmp_path,
        "DELETE",
        origin,
    )

    reader_ready = Event()
    writer_staged = Event()
    reader_finished = Event()

    def reader():

        with connect(
            data["path"],
            data["recursive"],
        ) as c:

            c.execute("PRAGMA query_only=ON")
            c.execute("BEGIN")

            before = atomic_search_with_navigation(
                c,
                data["limited"],
                now=data["now"],
            )

            assert ids(before) == (8,)

            reader_ready.set()

            assert writer_staged.wait(
                timeout=TIMEOUT
            )

            during = atomic_search_with_navigation(
                c,
                data["limited"],
                now=data["now"],
            )

            assert during == before

            c.commit()

        reader_finished.set()

        return during

    def writer():

        assert reader_ready.wait(
            timeout=TIMEOUT
        )

        with connect(
            data["path"],
            data["recursive"],
        ) as c:

            c.execute("BEGIN IMMEDIATE")

            revoke_on_connection(c, data)

            writer_staged.set()

            assert reader_finished.wait(
                timeout=TIMEOUT
            )

            c.commit()

    with ThreadPoolExecutor(
        max_workers=2
    ) as executor:

        first = executor.submit(reader)
        second = executor.submit(writer)

        assert ids(
            first.result(timeout=TIMEOUT)
        ) == (8,)

        second.result(timeout=TIMEOUT)

    assert_empty(read_search(data))
    assert_integrity(data)


@pytest.mark.parametrize("journal", JOURNAL_MODES)
@pytest.mark.parametrize("origin", ORIGINS)
def test_uncommitted_revocation_rollback(
    candidate,
    tmp_path,
    journal,
    origin,
):

    data = prepare_database(
        candidate,
        tmp_path,
        journal,
        origin,
    )

    expected = read_search(data)

    assert ids(expected) == (8,)

    staged = Event()
    read_finished = Event()

    def writer():

        with connect(
            data["path"],
            data["recursive"],
        ) as c:

            c.execute("BEGIN IMMEDIATE")

            revoke_on_connection(c, data)

            staged.set()

            assert read_finished.wait(
                timeout=TIMEOUT
            )

            c.rollback()

    def reader():

        assert staged.wait(
            timeout=TIMEOUT
        )

        try:

            result = read_search(data)

            assert result == expected

            return result

        finally:

            read_finished.set()

    with ThreadPoolExecutor(
        max_workers=2
    ) as executor:

        first = executor.submit(writer)
        second = executor.submit(reader)

        assert second.result(
            timeout=TIMEOUT
        ) == expected

        first.result(timeout=TIMEOUT)

    assert read_search(data) == expected
    assert_integrity(data)


@pytest.mark.parametrize("journal", JOURNAL_MODES)
@pytest.mark.parametrize("origin", ORIGINS)
def test_fresh_pagination_after_revocation(
    candidate,
    tmp_path,
    journal,
    origin,
):

    data = prepare_database(
        candidate,
        tmp_path,
        journal,
        origin,
        two_grants=True,
    )

    first = read_search(
        data,
        offset=0,
        limit=1,
    )

    assert ids(first) == (8,)
    assert first.search.total == 2
    assert first.search.has_more is True

    commit_revocation(data)

    fresh_first = read_search(
        data,
        offset=0,
        limit=1,
    )

    assert ids(fresh_first) == (10,)
    assert fresh_first.search.total == 1
    assert fresh_first.search.has_more is False

    fresh_second = read_search(
        data,
        offset=1,
        limit=1,
    )

    assert ids(fresh_second) == ()
    assert fresh_second.search.total == 1
    assert fresh_second.search.has_more is False

    assert fresh_second.navigation == (
        fresh_first.navigation
    )

    assert nav_ids(fresh_first) == {1, 9}

    assert_integrity(data)


@pytest.mark.parametrize("journal", JOURNAL_MODES)
@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("workers", (3, 6))
def test_parallel_role_isolation(
    candidate,
    tmp_path,
    journal,
    origin,
    workers,
):

    data = prepare_database(
        candidate,
        tmp_path,
        journal,
        origin,
    )

    expected = {
        role: read_search(data, role=role)
        for role in ("admin", "viewer", "limited")
    }

    assert expected["admin"].search.total == 10
    assert expected["viewer"].search.total == 10
    assert ids(expected["limited"]) == (8,)

    barrier = Barrier(workers)

    def worker(role):

        barrier.wait(timeout=TIMEOUT)

        for _ in range(3):

            result = read_search(
                data,
                role=role,
            )

            assert result == expected[role]

        return role

    roles = (
        "admin",
        "viewer",
        "limited",
    )

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        futures = [
            executor.submit(
                worker,
                roles[index % 3],
            )
            for index in range(workers)
        ]

        for future in futures:

            assert future.result(
                timeout=TIMEOUT
            ) in roles

    assert_integrity(data)


@pytest.mark.parametrize("journal", JOURNAL_MODES)
@pytest.mark.parametrize("origin", ORIGINS)
def test_parallel_hidden_metadata_noninterference(
    candidate,
    tmp_path,
    journal,
    origin,
):

    data = prepare_database(
        candidate,
        tmp_path,
        journal,
        origin,
    )

    expected = read_search(data)

    secret = "PRIVATE-CONCURRENT-METADATA"

    committed = Event()

    def writer():

        with connect(
            data["path"],
            data["recursive"],
        ) as c:

            c.execute("BEGIN IMMEDIATE")

            c.execute(
                """
                UPDATE main.records
                SET title=?,platform=?,part=?
                WHERE id<>8
                """,
                (secret, secret, secret),
            )

            c.commit()

        committed.set()

    def reader():

        assert committed.wait(
            timeout=TIMEOUT
        )

        actual = read_search(data)

        assert actual == expected
        assert secret not in repr(actual)

        filtered = read_search(
            data,
            query=secret,
        )

        assert filtered.search.total == 0
        assert filtered.search.items == ()
        assert filtered.navigation == (
            expected.navigation
        )

        return actual

    with ThreadPoolExecutor(
        max_workers=5
    ) as executor:

        readers = [
            executor.submit(reader)
            for _ in range(4)
        ]

        writer_future = executor.submit(writer)

        writer_future.result(
            timeout=TIMEOUT
        )

        for future in readers:

            assert future.result(
                timeout=TIMEOUT
            ) == expected

    assert_integrity(data)


@pytest.mark.parametrize("journal", JOURNAL_MODES)
@pytest.mark.parametrize("origin", ORIGINS)
def test_reopen_after_committed_revocation(
    candidate,
    tmp_path,
    journal,
    origin,
):

    data = prepare_database(
        candidate,
        tmp_path,
        journal,
        origin,
    )

    assert ids(read_search(data)) == (8,)

    commit_revocation(data)

    for _ in range(5):

        assert_empty(read_search(data))

    assert_integrity(data)
