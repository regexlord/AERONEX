from backend.database.provider import sqlite3
import importlib

from pathlib import Path
from contextlib import closing

import pytest

from backend.database.db import db, ManagedConnection


pytestmark = pytest.mark.integration


@pytest.fixture
def database(tmp_path):

    path = tmp_path / "lifecycle.db"

    with db(path) as connection:

        connection.execute(
            """
            CREATE TABLE items(
                id INTEGER PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )

    return path


def assert_closed(connection):

    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")


def read_items(database):

    with db(database) as connection:

        return [
            row["value"]
            for row in connection.execute(
                "SELECT value FROM items ORDER BY id"
            )
        ]


def test_managed_connection_type(database):

    with db(database) as connection:

        assert isinstance(connection, ManagedConnection)
        assert isinstance(connection, sqlite3.Connection)

    assert_closed(connection)


def test_connection_configuration(database):

    with db(database) as connection:

        assert connection.row_factory is sqlite3.Row

        assert connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] == 1

        assert connection.execute(
            "PRAGMA busy_timeout"
        ).fetchone()[0] == 15000

    assert_closed(connection)


def test_successful_transaction_commits_and_closes(database):

    with db(database) as connection:

        connection.execute(
            "INSERT INTO items(value) VALUES(?)",
            ("committed",)
        )

        assert connection.in_transaction

    assert_closed(connection)

    assert read_items(database) == ["committed"]


def test_exception_rolls_back_and_closes(database):

    with pytest.raises(
        RuntimeError,
        match="Synthetic transaction failure"
    ):

        with db(database) as connection:

            connection.execute(
                "INSERT INTO items(value) VALUES(?)",
                ("rollback",)
            )

            raise RuntimeError(
                "Synthetic transaction failure"
            )

    assert_closed(connection)

    assert read_items(database) == []


def test_integrity_error_rolls_back_and_closes(database):

    with pytest.raises(sqlite3.IntegrityError):

        with db(database) as connection:

            connection.execute(
                "INSERT INTO items(id,value) VALUES(?,?)",
                (1, "first")
            )

            connection.execute(
                "INSERT INTO items(id,value) VALUES(?,?)",
                (1, "duplicate")
            )

    assert_closed(connection)

    assert read_items(database) == []


def test_commit_failure_closes_connection(database):

    with db(database) as connection:

        connection.execute(
            "CREATE TABLE parent(id INTEGER PRIMARY KEY)"
        )

        connection.execute(
            """
            CREATE TABLE child(
                parent_id INTEGER,
                FOREIGN KEY(parent_id)
                    REFERENCES parent(id)
                    DEFERRABLE INITIALLY DEFERRED
            )
            """
        )

    with pytest.raises(sqlite3.IntegrityError):

        with db(database) as connection:

            connection.execute(
                "INSERT INTO child(parent_id) VALUES(999)"
            )

            assert connection.in_transaction

    assert_closed(connection)

    with db(database) as verification:

        assert verification.execute(
            "SELECT COUNT(*) FROM child"
        ).fetchone()[0] == 0

        assert verification.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []


def test_configuration_failure_closes_connection(
    database, monkeypatch
):

    module = importlib.import_module(
        "backend.database.db"
    )

    original_connect = sqlite3.connect
    opened = []

    class FailingConnection(ManagedConnection):

        def execute(self, sql, *args, **kwargs):

            if sql == "PRAGMA busy_timeout=15000":

                raise sqlite3.OperationalError(
                    "Synthetic configuration failure"
                )

            return super().execute(
                sql, *args, **kwargs
            )

    def failing_connect(*args, **kwargs):

        kwargs["factory"] = FailingConnection

        connection = original_connect(
            *args, **kwargs
        )

        opened.append(connection)

        return connection

    monkeypatch.setattr(
        module.sqlite3,
        "connect",
        failing_connect
    )

    with pytest.raises(
        sqlite3.OperationalError,
        match="Synthetic configuration failure"
    ):

        module.db(database)

    assert len(opened) == 1

    assert_closed(opened[0])


def test_nested_context_rejected(database):

    with db(database) as connection:

        with pytest.raises(
            RuntimeError,
            match="Nested connection contexts"
        ):

            with connection:
                pytest.fail("Unexpected nested context")

        connection.execute(
            "INSERT INTO items(value) VALUES(?)",
            ("outer context",)
        )

    assert_closed(connection)

    assert read_items(database) == ["outer context"]


def test_direct_connection_compatibility(database):

    connection = db(database)

    try:

        connection.execute(
            "INSERT INTO items(value) VALUES(?)",
            ("direct",)
        )

        connection.commit()

        assert not connection.in_transaction

        assert connection.execute(
            "SELECT 1"
        ).fetchone()[0] == 1

    finally:

        connection.close()

    assert_closed(connection)

    assert read_items(database) == ["direct"]


def test_closing_context_compatibility(database):

    with closing(db(database)) as connection:

        assert connection.execute(
            "SELECT 1"
        ).fetchone()[0] == 1

    assert_closed(connection)


def test_backup_compatibility(database):

    with db(database) as connection:

        connection.execute(
            "INSERT INTO items(value) VALUES(?)",
            ("backup",)
        )

    with closing(db(database)) as original:

        with closing(
            sqlite3.connect(":memory:")
        ) as destination:

            original.backup(destination)

            assert destination.execute(
                "SELECT value FROM items"
            ).fetchone()[0] == "backup"

    assert_closed(original)


def test_explicit_begin_immediate(database):

    with db(database) as connection:

        connection.execute("BEGIN IMMEDIATE")

        assert connection.in_transaction

        connection.execute(
            "INSERT INTO items(value) VALUES(?)",
            ("immediate",)
        )

    assert_closed(connection)

    assert read_items(database) == ["immediate"]


def test_explicit_rollback_preserved(database):

    with db(database) as connection:

        connection.execute(
            "INSERT INTO items(value) VALUES(?)",
            ("discarded",)
        )

        connection.rollback()

        assert not connection.in_transaction

    assert_closed(connection)

    assert read_items(database) == []


def test_independent_connection_contexts(database):

    with db(database) as first:

        with db(database) as second:

            assert first is not second

            assert second.execute(
                "SELECT 1"
            ).fetchone()[0] == 1

        assert_closed(second)

        assert first.execute(
            "SELECT 1"
        ).fetchone()[0] == 1

    assert_closed(first)


def test_database_file_released_after_context(database):

    with db(database) as connection:

        connection.execute(
            "SELECT * FROM items"
        ).fetchall()

    assert_closed(connection)

    destination = database.with_name(
        "renamed_lifecycle.db"
    )

    database.rename(destination)

    assert destination.is_file()
    assert not database.exists()


def test_api_fixture_uses_managed_connection(api_client):

    module = importlib.import_module(
        "backend.authentication.auth"
    )

    with module.db() as connection:

        assert isinstance(
            connection,
            ManagedConnection
        )

        databases = connection.execute(
            "PRAGMA database_list"
        ).fetchall()

        main_database = next(
            row["file"]
            for row in databases
            if row["name"] == "main"
        )

        assert Path(main_database).resolve() == (
            api_client["database"].resolve()
        )

    assert_closed(connection)
