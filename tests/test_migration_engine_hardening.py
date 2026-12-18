"""Migration engine recovery and concurrency regression tests."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier
import hashlib
import json
from backend.database.provider import sqlite3

import pytest

from backend.database import migrations
from backend.database.configuration import configure_connection
from backend.database.indexes import (
    ensure_indexes,
    get_index_status,
    require_indexes,
)
from backend.database.transactions import write_transaction


pytestmark = pytest.mark.migration


def connect(path):

    connection = sqlite3.connect(
        str(path),
        timeout=15
    )

    configure_connection(connection)

    return connection


@pytest.fixture
def database(tmp_path, monkeypatch, isolated_connection):

    path = tmp_path / "migration_test.db"

    monkeypatch.setattr(
        migrations.Path,
        "home",
        lambda: tmp_path
    )

    with closing(connect(path)) as destination:

        for name in (
            "users",
            "records",
            "backgrounds",
            "settings"
        ):

            sql = isolated_connection.execute(
                "SELECT sql FROM sqlite_master "
                "WHERE type='table' AND name=?",
                (name,)
            ).fetchone()[0]

            destination.execute(sql)

        destination.execute(
            "INSERT INTO records "
            "(code,title,kind,restricted) "
            "VALUES(?,?,?,?)",
            ("TEST", "Migration test", "topic", 0)
        )

        destination.commit()

    return path


def version(connection):

    return connection.execute(
        "PRAGMA user_version"
    ).fetchone()[0]


def backups(path):

    folder = (
        path.parent / "Aeronex_Private_Backups"
    )

    return sorted(
        folder.glob("migration_*.db")
    )


def verify_integrity(connection):

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()


def verify_backup(path):

    metadata = json.loads(
        path.with_suffix(".json").read_text(
            encoding="utf-8"
        )
    )

    assert metadata["sha256"] == hashlib.sha256(
        path.read_bytes()
    ).hexdigest()

    assert metadata["size"] == path.stat().st_size
    assert metadata["schema_version"] == 0
    assert metadata["foreign_key_violations"] == 0

    with closing(connect(path)) as connection:

        assert version(connection) == 0

        assert connection.execute(
            "SELECT code,title FROM records"
        ).fetchall() == [
            ("TEST", "Migration test")
        ]

        verify_integrity(connection)


@pytest.mark.integration
def test_file_migration_and_recovery(database):

    with closing(connect(database)) as connection:

        migrations.migrate(connection)

        assert version(connection) == 4
        assert not connection.in_transaction

        verify_integrity(connection)

    assert len(backups(database)) == 1

    verify_backup(backups(database)[0])


@pytest.mark.integration
def test_repeated_migration_does_not_create_backup(database):

    with closing(connect(database)) as connection:

        migrations.migrate(connection)

        original = backups(database)

        for _ in range(5):
            migrations.migrate(connection)

        assert version(connection) == 4
        assert backups(database) == original


@pytest.mark.integration
@pytest.mark.parametrize("workers", [2, 4, 8, 16])
def test_concurrent_migration(database, workers):

    barrier = Barrier(workers, timeout=30)

    def worker():

        with closing(connect(database)) as connection:

            barrier.wait()

            migrations.migrate(connection)

            return (
                version(connection),
                connection.in_transaction
            )

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        results = list(
            executor.map(
                lambda _: worker(),
                range(workers)
            )
        )

    assert results == [(4, False)] * workers

    assert len(backups(database)) == 1

    verify_backup(backups(database)[0])

    with closing(connect(database)) as connection:

        verify_integrity(connection)

        assert connection.execute(
            "SELECT COUNT(*) FROM records"
        ).fetchone()[0] == 1


@pytest.mark.integration
@pytest.mark.security
def test_active_transaction_rejected(database):

    with closing(connect(database)) as connection:

        connection.execute("BEGIN IMMEDIATE")

        try:

            with pytest.raises(RuntimeError):
                migrations.migrate(connection)

            assert connection.in_transaction
            assert version(connection) == 0

        finally:
            connection.rollback()

    assert not backups(database)


@pytest.mark.integration
@pytest.mark.security
def test_query_only_connection_rejected(database):

    with closing(connect(database)) as connection:

        connection.execute("PRAGMA query_only=ON")

        with pytest.raises(RuntimeError):
            migrations.migrate(connection)

        assert version(connection) == 0
        assert not connection.in_transaction

    assert not backups(database)


@pytest.mark.integration
@pytest.mark.security
def test_foreign_keys_disabled_rejected(database):

    with closing(connect(database)) as connection:

        connection.execute("PRAGMA foreign_keys=OFF")

        with pytest.raises(migrations.MigrationError):
            migrations.migrate(connection)

        assert version(connection) == 0

    assert not backups(database)


@pytest.mark.integration
@pytest.mark.security
@pytest.mark.parametrize("newer_version", [5, 6, 100, 999])
def test_newer_schema_rejected(database, newer_version):

    with closing(connect(database)) as connection:

        connection.execute(
            "PRAGMA user_version=" + str(newer_version)
        )

        with pytest.raises(migrations.MigrationError):
            migrations.migrate(connection)

        assert version(connection) == newer_version
        assert not connection.in_transaction

    assert not backups(database)


@pytest.mark.integration
def test_backup_failure_prevents_migration(
    database,
    monkeypatch
):

    def fail(connection):
        raise OSError("Intentional backup failure")

    monkeypatch.setattr(
        migrations,
        "backup_database",
        fail
    )

    with closing(connect(database)) as connection:

        with pytest.raises(OSError):
            migrations.migrate(connection)

        assert version(connection) == 0
        assert not connection.in_transaction

        verify_integrity(connection)


@pytest.mark.integration
def test_schema_failure_rolls_back(
    database,
    monkeypatch
):

    original = migrations._apply_legacy_schema

    def fail(connection):

        original(connection)

        connection.execute(
            "CREATE TABLE intentional_failure(id INTEGER)"
        )

        raise RuntimeError("Intentional schema failure")

    monkeypatch.setattr(
        migrations,
        "_apply_legacy_schema",
        fail
    )

    with closing(connect(database)) as connection:

        with pytest.raises(RuntimeError):
            migrations.migrate(connection)

        assert version(connection) == 0
        assert not connection.in_transaction

        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table'"
            )
        }

        assert "intentional_failure" not in tables
        assert "s1000d_modules" not in tables

        verify_integrity(connection)

    assert len(backups(database)) == 1

    verify_backup(backups(database)[0])


@pytest.mark.integration
def test_failed_migration_can_be_retried(
    database,
    monkeypatch
):

    original = migrations._apply_legacy_schema

    def fail(connection):

        original(connection)

        raise RuntimeError("Intentional failure")

    with monkeypatch.context() as context:

        context.setattr(
            migrations,
            "_apply_legacy_schema",
            fail
        )

        with closing(connect(database)) as connection:

            with pytest.raises(RuntimeError):
                migrations.migrate(connection)

            assert version(connection) == 0

    with closing(connect(database)) as connection:

        migrations.migrate(connection)

        assert version(connection) == 4

        verify_integrity(connection)

    assert len(backups(database)) == 2

    for path in backups(database):
        verify_backup(path)


@pytest.mark.integration
def test_backup_publication_failure_cleanup(
    database,
    monkeypatch
):

    original = migrations.os.replace

    def fail_manifest(source, destination):

        if Path(destination).suffix == ".json":
            raise OSError("Manifest publication failed")

        return original(source, destination)

    monkeypatch.setattr(
        migrations.os,
        "replace",
        fail_manifest
    )

    with closing(connect(database)) as connection:

        with pytest.raises(OSError):
            migrations.migrate(connection)

        assert version(connection) == 0
        assert not connection.in_transaction

    folder = (
        database.parent / "Aeronex_Private_Backups"
    )

    assert not list(folder.iterdir())


@pytest.mark.integration
def test_index_and_version_atomic_rollback(database):

    with closing(connect(database)) as connection:

        migrations.migrate(connection)

        assert get_index_status(connection)["missing"] == 8

        with pytest.raises(RuntimeError):

            with write_transaction(connection):

                ensure_indexes(connection)

                require_indexes(connection)

                connection.execute(
                    "PRAGMA user_version=5"
                )

                raise RuntimeError(
                    "Intentional transition failure"
                )

        assert version(connection) == 4
        assert get_index_status(connection)["missing"] == 8

        verify_integrity(connection)


@pytest.mark.integration
def test_simulated_version_transition(database):

    with closing(connect(database)) as connection:

        migrations.migrate(connection)

        with write_transaction(connection):

            ensure_indexes(connection)

            require_indexes(connection)

            connection.execute(
                "PRAGMA user_version=5"
            )

        assert version(connection) == 5
        assert get_index_status(connection)["present"] == 8

        verify_integrity(connection)

        assert connection.execute(
            "SELECT code,title FROM records"
        ).fetchall() == [
            ("TEST", "Migration test")
        ]


@pytest.mark.integration
def test_no_temporary_backup_artifacts(database):

    with closing(connect(database)) as connection:

        migrations.migrate(connection)

    folder = (
        database.parent / "Aeronex_Private_Backups"
    )

    files = list(folder.iterdir())

    assert len(files) == 2

    assert {path.suffix for path in files} == {
        ".db", ".json"
    }

    assert not any(
        path.name.startswith(".migration_")
        for path in files
    )
