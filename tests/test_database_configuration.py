"""Regression tests for central SQLite configuration."""

import hashlib
from backend.database.provider import sqlite3

from contextlib import closing

import pytest

from backend.database.db import db

from backend.database.configuration import (
    CONNECTION_TIMEOUT_SECONDS,
    BUSY_TIMEOUT_MS,
    CACHE_SIZE_KIB,
    WAL_AUTOCHECKPOINT_PAGES,
    JOURNAL_SIZE_LIMIT_BYTES,
    CONNECTION_PRAGMAS,
    SQLiteConfigurationError,
    configure_connection,
    inspect_connection,
)


EXPECTED = {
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
}


@pytest.fixture
def database_path(tmp_path):
    return tmp_path / "configuration_test.db"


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


@pytest.mark.unit
def test_configuration_constants():

    assert CONNECTION_TIMEOUT_SECONDS == 15
    assert BUSY_TIMEOUT_MS == 15000
    assert CACHE_SIZE_KIB == 2000
    assert WAL_AUTOCHECKPOINT_PAGES == 1000
    assert JOURNAL_SIZE_LIMIT_BYTES == 67108864


@pytest.mark.unit
def test_complete_pragma_policy():

    actual = {
        name: expected
        for name, _, expected in CONNECTION_PRAGMAS
    }

    assert len(CONNECTION_PRAGMAS) == 10
    assert actual == EXPECTED


@pytest.mark.integration
@pytest.mark.parametrize(
    "name,expected",
    list(EXPECTED.items())
)
def test_factory_applies_each_pragma(
    connection, name, expected
):

    actual = connection.execute(
        "PRAGMA " + name
    ).fetchone()

    assert actual is not None
    assert actual[0] == expected


@pytest.mark.integration
def test_configuration_returns_same_connection(
    connection
):

    assert configure_connection(connection) is connection

    assert connection.execute(
        "SELECT 1"
    ).fetchone()[0] == 1


@pytest.mark.integration
def test_repeated_configuration_is_idempotent(
    connection
):

    first = inspect_connection(connection)

    configure_connection(connection)
    configure_connection(connection)

    assert inspect_connection(connection) == first


@pytest.mark.integration
def test_raw_connection_can_be_configured(
    database_path
):

    with closing(
        sqlite3.connect(database_path)
    ) as connection:

        configure_connection(connection)

        settings = inspect_connection(connection)

        for name, expected in EXPECTED.items():
            assert settings[name] == expected


@pytest.mark.integration
@pytest.mark.parametrize(
    "name,temporary_value",
    [
        ("foreign_keys", 0),
        ("busy_timeout", 250),
        ("synchronous", 0),
        ("locking_mode", "EXCLUSIVE"),
        ("recursive_triggers", 0),
        ("read_uncommitted", 1),
        ("cache_size", -100),
        ("wal_autocheckpoint", 20),
        ("journal_size_limit", 4096),
    ]
)
def test_configuration_restores_policy(
    connection, name, temporary_value
):

    connection.execute(
        f"PRAGMA {name}={temporary_value}"
    )

    assert connection.execute(
        f"PRAGMA {name}"
    ).fetchone()[0] != EXPECTED[name]

    configure_connection(connection)

    assert connection.execute(
        f"PRAGMA {name}"
    ).fetchone()[0] == EXPECTED[name]


@pytest.mark.integration
def test_configuration_preserves_delete_mode(
    connection
):

    assert connection.execute(
        "PRAGMA journal_mode"
    ).fetchone()[0] == "delete"

    configure_connection(connection)

    assert connection.execute(
        "PRAGMA journal_mode"
    ).fetchone()[0] == "delete"


@pytest.mark.integration
def test_configuration_preserves_user_version(
    connection
):

    connection.execute("PRAGMA user_version=4")

    configure_connection(connection)

    assert connection.execute(
        "PRAGMA user_version"
    ).fetchone()[0] == 4


@pytest.mark.integration
@pytest.mark.security
@pytest.mark.parametrize(
    "mode",
    ["DEFERRED", "IMMEDIATE", "EXCLUSIVE"]
)
def test_active_transaction_rejected(
    connection, mode
):

    connection.execute("BEGIN " + mode)

    connection.execute(
        "INSERT INTO probe VALUES (1, 'pending')"
    )

    statements = []
    connection.set_trace_callback(statements.append)

    try:

        with pytest.raises(
            SQLiteConfigurationError,
            match="active transaction"
        ):
            configure_connection(connection)

    finally:
        connection.set_trace_callback(None)

    assert statements == []
    assert connection.in_transaction

    assert connection.execute(
        "SELECT value FROM probe WHERE id=1"
    ).fetchone()[0] == "pending"

    connection.rollback()

    assert connection.execute(
        "SELECT COUNT(*) FROM probe"
    ).fetchone()[0] == 0


@pytest.mark.integration
def test_configuration_rejection_preserves_commit(
    connection
):

    connection.execute(
        "INSERT INTO probe VALUES (1, 'committed')"
    )

    with pytest.raises(SQLiteConfigurationError):
        configure_connection(connection)

    connection.commit()

    assert not connection.in_transaction

    assert connection.execute(
        "SELECT value FROM probe"
    ).fetchone()[0] == "committed"


class FakeCursor:

    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class FakeConnection:

    def __init__(
        self,
        overrides=None,
        fail_sql=None
    ):

        self.in_transaction = False
        self.overrides = overrides or {}
        self.fail_sql = fail_sql
        self.statements = []

    def execute(self, sql):

        self.statements.append(sql)

        if sql == self.fail_sql:
            raise sqlite3.OperationalError(
                "Injected configuration failure"
            )

        if sql in self.overrides:
            return FakeCursor(self.overrides[sql])

        if sql.startswith("PRAGMA "):

            name = sql[7:]

            if name in EXPECTED:
                return FakeCursor((EXPECTED[name],))

        return FakeCursor(None)


@pytest.mark.unit
@pytest.mark.parametrize(
    "name",
    list(EXPECTED)
)
def test_incorrect_pragma_value_rejected(name):

    connection = FakeConnection(
        overrides={
            "PRAGMA " + name: ("incorrect",)
        }
    )

    with pytest.raises(
        SQLiteConfigurationError,
        match="PRAGMA " + name
    ):
        configure_connection(connection)


@pytest.mark.unit
@pytest.mark.parametrize(
    "name",
    [
        name for name in EXPECTED
        if name != "mmap_size"
    ]
)
def test_missing_required_pragma_rejected(name):

    connection = FakeConnection(
        overrides={
            "PRAGMA " + name: None
        }
    )

    with pytest.raises(
        SQLiteConfigurationError,
        match="PRAGMA " + name
    ):
        configure_connection(connection)


@pytest.mark.unit
def test_missing_mmap_size_is_supported():

    connection = FakeConnection(
        overrides={"PRAGMA mmap_size": None}
    )

    assert configure_connection(connection) is connection


@pytest.mark.unit
@pytest.mark.parametrize(
    "sql",
    [
        "PRAGMA foreign_keys=ON",
        "PRAGMA busy_timeout",
        "PRAGMA mmap_size=0"
    ]
)
def test_sqlite_configuration_error_propagates(sql):

    connection = FakeConnection(fail_sql=sql)

    with pytest.raises(
        sqlite3.OperationalError,
        match="Injected configuration failure"
    ):
        configure_connection(connection)


@pytest.mark.integration
def test_memory_database_configuration():

    with closing(db(":memory:")) as connection:

        settings = inspect_connection(connection)

        for name, expected in EXPECTED.items():

            if name == "mmap_size":
                assert settings[name] in (None, 0)
            else:
                assert settings[name] == expected

        assert settings["journal_mode"] == "memory"

        assert configure_connection(connection) is connection


@pytest.mark.integration
def test_inspection_contains_complete_inventory(
    connection
):

    settings = inspect_connection(connection)

    assert set(settings) == set(EXPECTED) | {
        "journal_mode",
        "page_size",
        "secure_delete",
        "trusted_schema",
        "user_version",
    }

    assert settings["page_size"] > 0
    assert settings["journal_mode"] == "delete"


@pytest.mark.unit
def test_inspection_handles_unavailable_values():

    connection = FakeConnection(
        overrides={
            "PRAGMA mmap_size": None,
            "PRAGMA trusted_schema": None
        }
    )

    settings = inspect_connection(connection)

    assert settings["mmap_size"] is None
    assert settings["trusted_schema"] is None


@pytest.mark.integration
def test_inspection_executes_only_read_pragmas(
    connection
):

    statements = []

    connection.set_trace_callback(
        statements.append
    )

    try:
        settings = inspect_connection(connection)
    finally:
        connection.set_trace_callback(None)

    assert len(statements) == len(settings)

    assert all(
        sql.upper().startswith("PRAGMA ")
        and "=" not in sql
        for sql in statements
    )


@pytest.mark.integration
def test_inspection_preserves_physical_database(
    connection, database_path
):

    before = hashlib.sha256(
        database_path.read_bytes()
    ).hexdigest()

    inspect_connection(connection)

    after = hashlib.sha256(
        database_path.read_bytes()
    ).hexdigest()

    assert before == after
    assert not connection.in_transaction


@pytest.mark.integration
def test_inspection_preserves_active_transaction(
    connection
):

    connection.execute(
        "INSERT INTO probe VALUES (1, 'pending')"
    )

    settings = inspect_connection(connection)

    assert settings["foreign_keys"] == 1
    assert connection.in_transaction

    connection.rollback()

    assert connection.execute(
        "SELECT COUNT(*) FROM probe"
    ).fetchone()[0] == 0


@pytest.mark.integration
def test_read_only_inspection(database_path):

    with closing(db(database_path)) as connection:
        connection.execute(
            "CREATE TABLE probe (id INTEGER)"
        )
        connection.commit()

    uri = database_path.resolve().as_uri() + "?mode=ro"

    with closing(
        sqlite3.connect(uri, uri=True)
    ) as connection:

        settings = inspect_connection(connection)

        assert settings["journal_mode"] == "delete"
        assert settings["page_size"] > 0

        assert connection.execute(
            "SELECT COUNT(*) FROM probe"
        ).fetchone()[0] == 0


@pytest.mark.integration
def test_independent_connection_configuration(
    database_path
):

    with closing(db(database_path)) as first:

        first.execute("PRAGMA busy_timeout=123")

        with closing(db(database_path)) as second:

            assert second.execute(
                "PRAGMA busy_timeout"
            ).fetchone()[0] == 15000

            assert first.execute(
                "PRAGMA busy_timeout"
            ).fetchone()[0] == 123


@pytest.mark.integration
@pytest.mark.security
def test_foreign_key_policy_is_enforced(connection):

    connection.execute(
        "CREATE TABLE parent (id INTEGER PRIMARY KEY)"
    )

    connection.execute(
        "CREATE TABLE child ("
        "parent_id INTEGER REFERENCES parent(id))"
    )

    connection.commit()

    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(
            "INSERT INTO child VALUES (999)"
        )

    connection.rollback()

    assert connection.execute(
        "SELECT COUNT(*) FROM child"
    ).fetchone()[0] == 0

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.integration
@pytest.mark.security
def test_recursive_triggers_protect_replace(
    connection
):

    connection.execute(
        "INSERT INTO probe VALUES (1, 'original')"
    )

    connection.execute(
        "CREATE TRIGGER probe_no_delete "
        "BEFORE DELETE ON probe "
        "BEGIN "
        "SELECT RAISE(ABORT, 'Protected record'); "
        "END"
    )

    connection.commit()

    with pytest.raises(
        sqlite3.IntegrityError,
        match="Protected record"
    ):
        connection.execute(
            "INSERT OR REPLACE INTO probe "
            "VALUES (1, 'modified')"
        )

    connection.rollback()

    assert connection.execute(
        "SELECT value FROM probe WHERE id=1"
    ).fetchone()[0] == "original"


@pytest.mark.integration
def test_full_synchronous_policy(connection):

    assert connection.execute(
        "PRAGMA synchronous"
    ).fetchone()[0] == 2


@pytest.mark.integration
def test_database_integrity_after_configuration(
    connection
):

    configure_connection(connection)

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.integration
def test_configuration_releases_windows_file_handle(
    database_path
):

    with db(database_path) as connection:

        connection.execute(
            "CREATE TABLE probe (id INTEGER)"
        )

    renamed = database_path.with_suffix(".renamed")

    database_path.rename(renamed)
    renamed.rename(database_path)

    assert database_path.is_file()

    assert not any(
        database_path.with_name(
            database_path.name + suffix
        ).exists()
        for suffix in ("-wal", "-shm", "-journal")
    )
