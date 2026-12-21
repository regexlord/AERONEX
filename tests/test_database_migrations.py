from backend.database.provider import sqlite3
from backend.database.dump import iter_sql_dump
from pathlib import Path
from contextlib import closing

import pytest

from backend.database.migrations import (
    migrate,
    SCHEMA_VERSION
)


pytestmark = pytest.mark.migration


@pytest.fixture
def legacy_database(tmp_path, monkeypatch):

    monkeypatch.setattr(
        Path,
        "home",
        lambda: tmp_path
    )

    with closing(sqlite3.connect(":memory:")) as connection:

        connection.row_factory = sqlite3.Row

        connection.execute("PRAGMA foreign_keys=ON")

        connection.executescript('''
            CREATE TABLE users(
                name TEXT PRIMARY KEY,
                role TEXT,
                salt TEXT,
                digest TEXT
            );

            CREATE TABLE records(
                id INTEGER PRIMARY KEY,
                code TEXT,
                title TEXT,
                kind TEXT,
                platform TEXT,
                part TEXT,
                restricted INTEGER,
                filename TEXT,
                stored TEXT
            );

            CREATE TABLE backgrounds(
                slot TEXT PRIMARY KEY,
                stored TEXT
            );

            CREATE TABLE settings(
                key TEXT PRIMARY KEY,
                value TEXT
            );
        ''')

        connection.commit()

        yield connection


def test_fresh_database_migration(legacy_database):

    migrate(legacy_database)

    assert legacy_database.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"


def test_schema_version(legacy_database):

    migrate(legacy_database)

    assert legacy_database.execute(
        "PRAGMA user_version"
    ).fetchone()[0] == SCHEMA_VERSION


def test_required_tables(legacy_database):

    migrate(legacy_database)

    tables = {
        row[0]
        for row in legacy_database.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table'"
        )
    }

    expected = {
        "users",
        "records",
        "backgrounds",
        "settings",
        "user_permissions",
        "audit_logs",
        "s1000d_modules",
        "s1000d_revisions",
        "s1000d_validation",
        "s1000d_applicability",
        "s1000d_references",
        "s1000d_media",
        "s1000d_publications",
        "s1000d_publication_items"
    }

    assert expected.issubset(tables)


def test_migration_idempotency(legacy_database):

    migrate(legacy_database)

    before = list(iter_sql_dump(legacy_database))

    migrate(legacy_database)

    after = list(iter_sql_dump(legacy_database))

    assert before == after


def test_newer_schema_rejected(legacy_database):

    newer = SCHEMA_VERSION + 1

    legacy_database.execute(
        f"PRAGMA user_version={newer}"
    )

    with pytest.raises(
        RuntimeError,
        match="newer AERONEX version"
    ):
        migrate(legacy_database)

    assert legacy_database.execute(
        "PRAGMA user_version"
    ).fetchone()[0] == newer


def test_migration_backup(legacy_database, tmp_path):

    legacy_database.execute(
        "INSERT INTO users VALUES(?,?,?,?)",
        ("backup-user", "01", "salt", "digest")
    )

    legacy_database.commit()

    migrate(legacy_database)

    backups = list(
        (tmp_path / "Aeronex_Private_Backups")
        .glob("migration_*.db")
    )

    assert len(backups) == 1

    with closing(sqlite3.connect(
        backups[0].as_uri() + "?mode=ro",
        uri=True
    )) as backup:

        assert backup.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert backup.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 0

        assert backup.execute(
            "SELECT name FROM users"
        ).fetchone()[0] == "backup-user"


def test_existing_user_preserved(legacy_database):

    original = (
        "legacy-user",
        "02",
        "original-salt",
        "original-digest"
    )

    legacy_database.execute(
        "INSERT INTO users VALUES(?,?,?,?)",
        original
    )

    legacy_database.commit()

    migrate(legacy_database)

    row = legacy_database.execute(
        "SELECT name,role,salt,digest FROM users "
        "WHERE name=?",
        ("legacy-user",)
    ).fetchone()

    assert tuple(row) == original


def test_existing_record_preserved(legacy_database):

    original = (
        1,
        "TEST-01",
        "Existing document",
        "document",
        "TEST",
        "Electrical",
        1,
        "example.pdf",
        "stored-example.pdf"
    )

    legacy_database.execute(
        "INSERT INTO records "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        original
    )

    legacy_database.commit()

    migrate(legacy_database)

    row = legacy_database.execute(
        "SELECT * FROM records WHERE id=1"
    ).fetchone()

    assert tuple(row) == original


def test_user_id_generation(legacy_database):

    legacy_database.execute(
        "INSERT INTO users VALUES(?,?,?,?)",
        ("old-user", "01", "salt", "digest")
    )

    legacy_database.commit()

    migrate(legacy_database)

    legacy_database.execute(
        "INSERT INTO users(name,role,salt,digest) "
        "VALUES(?,?,?,?)",
        ("new-user", "02", "salt", "digest")
    )

    legacy_database.commit()

    ids = [
        row[0]
        for row in legacy_database.execute(
            "SELECT user_id FROM users"
        )
    ]

    assert len(ids) == 2
    assert all(ids)
    assert len(set(ids)) == 2


def test_user_id_immutable(legacy_database):

    migrate(legacy_database)

    legacy_database.execute(
        "INSERT INTO users(name,role,salt,digest) "
        "VALUES(?,?,?,?)",
        ("protected-user", "01", "salt", "digest")
    )

    legacy_database.commit()

    before = legacy_database.execute(
        "SELECT user_id FROM users"
    ).fetchone()[0]

    with pytest.raises(sqlite3.IntegrityError):

        legacy_database.execute(
            "UPDATE users SET user_id=?",
            ("modified-id",)
        )

    legacy_database.rollback()

    after = legacy_database.execute(
        "SELECT user_id FROM users"
    ).fetchone()[0]

    assert before == after


def test_foreign_key_integrity(legacy_database):

    migrate(legacy_database)

    assert legacy_database.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] == 1

    assert not legacy_database.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()

    with pytest.raises(sqlite3.IntegrityError):

        legacy_database.execute(
            "INSERT INTO user_permissions "
            "(user_id,scope,target,granted_by) "
            "VALUES(?,?,?,?)",
            ("missing-user", "branch", "TEST", "missing-admin")
        )

    legacy_database.rollback()


def test_migration_rollback(legacy_database):

    before = list(iter_sql_dump(legacy_database))

    def deny_create_table(
        action, arg1, arg2, database, trigger
    ):

        if (
            action == sqlite3.SQLITE_CREATE_TABLE
            and arg1 == "s1000d_modules"
        ):
            return sqlite3.SQLITE_DENY

        return sqlite3.SQLITE_OK

    legacy_database.set_authorizer(
        deny_create_table
    )

    try:

        with pytest.raises(sqlite3.DatabaseError):
            migrate(legacy_database)

    finally:

        legacy_database.set_authorizer(
            lambda *args: sqlite3.SQLITE_OK
        )

    assert not legacy_database.in_transaction

    assert legacy_database.execute(
        "PRAGMA user_version"
    ).fetchone()[0] == 0

    after = list(iter_sql_dump(legacy_database))

    assert before == after
