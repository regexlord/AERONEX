"""SQLite error classification and contention regression."""

from backend.database.provider import sqlite3

from contextlib import closing
from dataclasses import FrozenInstanceError

import pytest

from backend.database.db import db
from backend.database.errors import (
    classify_database_error,
    DatabaseErrorKind
)
from backend.database.transactions import (
    write_transaction,
    read_transaction
)


@pytest.mark.unit
@pytest.mark.parametrize(
    "message, expected",
    [
        ("database is locked", "BUSY"),
        ("database is busy", "BUSY"),
        (" DATABASE IS LOCKED ", "BUSY"),
        ("database table is locked", "LOCKED"),
        ("database table is locked: entries", "LOCKED"),
        ("database schema is locked", "LOCKED"),
        ("database schema is locked: main", "LOCKED"),
        ("attempt to write a readonly database", "READONLY"),
        ("attempt to write a read-only database", "READONLY"),
        ("interrupted", "INTERRUPTED"),
        ("no such table: missing", "OTHER"),
        ("disk I/O error", "OTHER"),
        ("database disk image is malformed", "OTHER"),
        ("unrelated locked resource", "OTHER"),
        ("", "OTHER")
    ]
)
def test_legacy_operational_errors(message, expected):

    info = classify_database_error(
        sqlite3.OperationalError(message)
    )

    assert info.kind.value == expected
    assert info.sqlite_code is None
    assert info.primary_code is None
    assert info.is_contention == (
        expected in ("BUSY", "LOCKED")
    )

    assert info.classification_source == (
        "unclassified"
        if expected == "OTHER"
        else "legacy_message"
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "code, expected",
    [
        (5, "BUSY"),
        (261, "BUSY"),
        (517, "BUSY"),
        (773, "BUSY"),
        (6, "LOCKED"),
        (262, "LOCKED"),
        (518, "LOCKED"),
        (8, "READONLY"),
        (264, "READONLY"),
        (9, "INTERRUPTED"),
        (19, "CONSTRAINT"),
        (2067, "CONSTRAINT"),
        (787, "CONSTRAINT"),
        (10, "OTHER"),
        (11, "OTHER"),
        (1, "OTHER")
    ]
)
def test_primary_and_extended_error_codes(code, expected):

    error = sqlite3.OperationalError(
        "unrelated error message"
    )

    error.sqlite_errorcode = code
    error.sqlite_errorname = "SYNTHETIC_CODE"

    info = classify_database_error(error)

    assert info.kind.value == expected
    assert info.sqlite_code == code
    assert info.primary_code == (code & 0xff)
    assert info.sqlite_name == "SYNTHETIC_CODE"
    assert info.classification_source == "sqlite_code"


@pytest.mark.unit
@pytest.mark.parametrize(
    "code",
    [None, True, False, 0, -1, "5", 5.0]
)
def test_invalid_error_code_fallback(code):

    error = sqlite3.OperationalError(
        "database is locked"
    )

    error.sqlite_errorcode = code

    info = classify_database_error(error)

    assert info.kind == DatabaseErrorKind.BUSY
    assert info.sqlite_code is None
    assert info.classification_source == "legacy_message"


@pytest.mark.unit
@pytest.mark.parametrize(
    "message",
    [
        "UNIQUE constraint failed",
        "FOREIGN KEY constraint failed",
        "NOT NULL constraint failed",
        "CHECK constraint failed"
    ]
)
def test_legacy_integrity_errors(message):

    info = classify_database_error(
        sqlite3.IntegrityError(message)
    )

    assert info.kind == DatabaseErrorKind.CONSTRAINT
    assert info.classification_source == "exception_type"
    assert not info.is_contention


@pytest.mark.unit
@pytest.mark.parametrize(
    "error",
    [
        ValueError("database is locked"),
        RuntimeError("database is locked"),
        TypeError("invalid"),
        None,
        "database is locked"
    ]
)
def test_non_sqlite_error_rejection(error):

    with pytest.raises(TypeError):
        classify_database_error(error)


@pytest.mark.unit
def test_error_code_precedes_message():

    error = sqlite3.OperationalError(
        "database is locked"
    )

    error.sqlite_errorcode = 8

    info = classify_database_error(error)

    assert info.kind == DatabaseErrorKind.READONLY
    assert not info.is_contention


@pytest.mark.unit
def test_error_code_precedes_exception_type():

    error = sqlite3.IntegrityError("synthetic")
    error.sqlite_errorcode = 5

    assert classify_database_error(
        error
    ).kind == DatabaseErrorKind.BUSY


@pytest.mark.unit
def test_programming_error_not_contention():

    info = classify_database_error(
        sqlite3.ProgrammingError("database is locked")
    )

    assert info.kind == DatabaseErrorKind.OTHER
    assert not info.is_contention


@pytest.mark.unit
def test_invalid_error_name():

    error = sqlite3.OperationalError(
        "database is locked"
    )

    error.sqlite_errorname = 123

    assert classify_database_error(
        error
    ).sqlite_name is None


@pytest.mark.unit
def test_error_info_dictionary():

    info = classify_database_error(
        sqlite3.OperationalError("database is locked")
    )

    assert info.as_dict() == {
        "kind": "BUSY",
        "sqlite_code": None,
        "primary_code": None,
        "sqlite_name": None,
        "classification_source": "legacy_message",
        "is_contention": True
    }


@pytest.mark.unit
def test_error_info_immutable():

    info = classify_database_error(
        sqlite3.OperationalError("database is locked")
    )

    with pytest.raises(FrozenInstanceError):
        info.kind = DatabaseErrorKind.OTHER


@pytest.fixture
def lock_database(tmp_path):

    path = tmp_path / "contention.db"

    with db(path) as connection:

        assert connection.execute(
            "PRAGMA journal_mode"
        ).fetchone()[0] == "delete"

        connection.execute(
            "CREATE TABLE probe ("
            "id INTEGER PRIMARY KEY, "
            "value INTEGER NOT NULL UNIQUE)"
        )

        connection.executemany(
            "INSERT INTO probe VALUES (?,?)",
            [(1, 0), (2, 10)]
        )

    return path


@pytest.mark.integration
@pytest.mark.parametrize("timeout", [0, 25, 100])
def test_real_busy_at_begin(lock_database, timeout):

    with closing(db(lock_database)) as first:
        with closing(db(lock_database)) as second:

            second.execute(
                "PRAGMA busy_timeout=" + str(timeout)
            )

            with write_transaction(first):

                first.execute(
                    "UPDATE probe SET value=1 WHERE id=1"
                )

                with pytest.raises(
                    sqlite3.OperationalError
                ) as captured:

                    with write_transaction(second):
                        pytest.fail("Second writer entered")

                info = classify_database_error(
                    captured.value
                )

                assert info.kind == DatabaseErrorKind.BUSY
                assert info.is_contention
                assert not second.in_transaction
                assert first.in_transaction

            with write_transaction(second):

                second.execute(
                    "UPDATE probe SET value=2 WHERE id=1"
                )

            assert second.execute(
                "SELECT value FROM probe WHERE id=1"
            ).fetchone()[0] == 2

            assert second.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0] == "ok"


@pytest.mark.integration
@pytest.mark.parametrize("timeout", [0, 25, 100])
def test_real_busy_at_commit(lock_database, timeout):

    with closing(db(lock_database)) as reader:
        with closing(db(lock_database)) as writer:

            writer.execute(
                "PRAGMA busy_timeout=" + str(timeout)
            )

            with read_transaction(reader):

                assert reader.execute(
                    "SELECT value FROM probe WHERE id=1"
                ).fetchone()[0] == 0

                with pytest.raises(
                    sqlite3.OperationalError
                ) as captured:

                    with write_transaction(writer):

                        writer.execute(
                            "UPDATE probe SET value=1 "
                            "WHERE id=1"
                        )

                info = classify_database_error(
                    captured.value
                )

                assert info.kind == DatabaseErrorKind.BUSY
                assert not writer.in_transaction
                assert reader.in_transaction

                assert reader.execute(
                    "SELECT value FROM probe WHERE id=1"
                ).fetchone()[0] == 0

            assert writer.execute(
                "SELECT value FROM probe WHERE id=1"
            ).fetchone()[0] == 0

            with write_transaction(writer):

                writer.execute(
                    "UPDATE probe SET value=2 WHERE id=1"
                )

            assert writer.execute(
                "SELECT value FROM probe WHERE id=1"
            ).fetchone()[0] == 2


@pytest.mark.integration
def test_real_locked_error(lock_database):

    with closing(db(lock_database)) as connection:

        cursor = connection.execute(
            "SELECT * FROM probe"
        )

        assert cursor.fetchone() is not None

        try:

            with pytest.raises(
                sqlite3.OperationalError
            ) as captured:

                connection.execute("DROP TABLE probe")

            info = classify_database_error(
                captured.value
            )

            assert info.kind == DatabaseErrorKind.LOCKED
            assert info.is_contention

        finally:
            cursor.close()

        with write_transaction(connection):

            connection.execute(
                "UPDATE probe SET value=3 WHERE id=1"
            )

        assert connection.execute(
            "SELECT value FROM probe WHERE id=1"
        ).fetchone()[0] == 3


@pytest.mark.integration
def test_real_readonly_error(lock_database):

    uri = lock_database.resolve().as_uri() + "?mode=ro"

    with closing(
        sqlite3.connect(uri, uri=True)
    ) as connection:

        with pytest.raises(
            sqlite3.OperationalError
        ) as captured:

            connection.execute(
                "UPDATE probe SET value=5 WHERE id=1"
            )

        info = classify_database_error(
            captured.value
        )

        assert info.kind == DatabaseErrorKind.READONLY
        assert not info.is_contention


@pytest.mark.integration
def test_real_constraint_error(lock_database):

    with closing(db(lock_database)) as connection:

        with pytest.raises(
            sqlite3.IntegrityError
        ) as captured:

            with write_transaction(connection):

                connection.execute(
                    "INSERT INTO probe VALUES (3, 0)"
                )

        info = classify_database_error(
            captured.value
        )

        assert info.kind == DatabaseErrorKind.CONSTRAINT
        assert not connection.in_transaction
        assert not info.is_contention


@pytest.mark.integration
def test_real_interrupted_error(lock_database):

    with closing(db(lock_database)) as connection:

        connection.set_progress_handler(
            lambda: 1, 1
        )

        try:

            with pytest.raises(
                sqlite3.OperationalError
            ) as captured:

                connection.execute(
                    "SELECT SUM(value) FROM probe"
                ).fetchone()

        finally:
            connection.set_progress_handler(None, 0)

        info = classify_database_error(
            captured.value
        )

        assert info.kind == DatabaseErrorKind.INTERRUPTED
        assert not info.is_contention

        assert connection.execute(
            "SELECT COUNT(*) FROM probe"
        ).fetchone()[0] == 2


@pytest.mark.integration
def test_real_unclassified_error(lock_database):

    with closing(db(lock_database)) as connection:

        with pytest.raises(
            sqlite3.OperationalError
        ) as captured:

            connection.execute(
                "SELECT * FROM missing_table"
            )

        info = classify_database_error(
            captured.value
        )

        assert info.kind == DatabaseErrorKind.OTHER
        assert not info.is_contention


@pytest.mark.integration
def test_contention_connection_cleanup(lock_database):

    with db(lock_database) as first:
        with db(lock_database) as second:

            second.execute("PRAGMA busy_timeout=0")

            with write_transaction(first):

                with pytest.raises(
                    sqlite3.OperationalError
                ) as captured:

                    with write_transaction(second):
                        pytest.fail("Unexpected writer")

                assert classify_database_error(
                    captured.value
                ).is_contention

    renamed = lock_database.with_suffix(".renamed")

    lock_database.rename(renamed)
    renamed.rename(lock_database)

    with db(lock_database) as connection:

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []
