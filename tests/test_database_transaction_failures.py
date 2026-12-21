from backend.database.provider import sqlite3
from contextlib import closing

import pytest

import backend.database.transactions as manager


pytestmark = pytest.mark.unit


class FaultConnection(sqlite3.Connection):

    fail_begin = False
    fail_commit = False
    fail_rollback = False

    commit_calls = 0
    rollback_calls = 0
    close_calls = 0

    def execute(self, sql, parameters=()):

        if (
            self.fail_begin
            and sql.strip().upper().startswith("BEGIN")
        ):
            raise sqlite3.OperationalError(
                "forced begin failure"
            )

        return super().execute(sql, parameters)

    def commit(self):

        self.commit_calls += 1

        if self.fail_commit:

            raise sqlite3.OperationalError(
                "forced commit failure"
            )

        return super().commit()

    def rollback(self):

        self.rollback_calls += 1

        if self.fail_rollback:

            raise sqlite3.OperationalError(
                "forced rollback failure"
            )

        return super().rollback()

    def close(self):

        self.close_calls += 1

        return super().close()


@pytest.fixture
def fault_connection():

    connection = sqlite3.connect(
        ":memory:",
        factory=FaultConnection
    )

    try:

        connection.execute(
            "PRAGMA foreign_keys=ON"
        )

        connection.execute(
            "CREATE TABLE entries ("
            "id INTEGER PRIMARY KEY, "
            "value TEXT NOT NULL)"
        )

        connection.commit()

        connection.commit_calls = 0
        connection.rollback_calls = 0

        yield connection

    finally:

        connection.close()


def insert(connection, value):

    connection.execute(
        "INSERT INTO entries(value) VALUES (?)",
        (value,)
    )


def values(connection):

    return [
        row[0]
        for row in connection.execute(
            "SELECT value FROM entries ORDER BY id"
        ).fetchall()
    ]


def assert_closed(connection):

    with pytest.raises(sqlite3.ProgrammingError):

        connection.execute("SELECT 1")


def test_begin_failure_preserves_borrowed_connection(
    fault_connection
):

    connection = fault_connection

    connection.fail_begin = True

    with pytest.raises(
        sqlite3.OperationalError,
        match="forced begin failure"
    ):

        with manager.write_transaction(connection):

            pytest.fail("Transaction body executed")

    assert not connection.in_transaction
    assert connection.commit_calls == 0
    assert connection.rollback_calls == 0
    assert connection.close_calls == 0

    assert values(connection) == []


def test_begin_failure_closes_owned_connection(
    fault_connection,
    monkeypatch
):

    connection = fault_connection

    connection.fail_begin = True

    monkeypatch.setattr(
        manager,
        "db",
        lambda: connection
    )

    with pytest.raises(
        sqlite3.OperationalError,
        match="forced begin failure"
    ):

        with manager.write_transaction():

            pytest.fail("Transaction body executed")

    assert connection.close_calls == 1
    assert connection.commit_calls == 0
    assert connection.rollback_calls == 0

    assert_closed(connection)


def test_commit_failure_triggers_rollback(
    fault_connection
):

    connection = fault_connection

    connection.fail_commit = True

    with pytest.raises(
        sqlite3.OperationalError,
        match="forced commit failure"
    ):

        with manager.write_transaction(connection):

            insert(connection, "first")
            insert(connection, "second")

    assert connection.commit_calls == 1
    assert connection.rollback_calls == 1
    assert connection.close_calls == 0

    assert not connection.in_transaction
    assert values(connection) == []


def test_commit_failure_preserves_previous_data(
    fault_connection
):

    connection = fault_connection

    with manager.write_transaction(connection):

        insert(connection, "existing")

    connection.fail_commit = True

    with pytest.raises(sqlite3.OperationalError):

        with manager.write_transaction(connection):

            insert(connection, "temporary")

    assert values(connection) == ["existing"]

    assert not connection.in_transaction


def test_connection_reusable_after_commit_failure(
    fault_connection
):

    connection = fault_connection

    connection.fail_commit = True

    with pytest.raises(sqlite3.OperationalError):

        with manager.write_transaction(connection):

            insert(connection, "discarded")

    connection.fail_commit = False

    with manager.write_transaction(connection):

        insert(connection, "recovered")

    assert values(connection) == ["recovered"]


def test_owned_commit_failure_rolls_back_and_closes(
    fault_connection,
    monkeypatch
):

    connection = fault_connection

    connection.fail_commit = True

    monkeypatch.setattr(
        manager,
        "db",
        lambda: connection
    )

    with pytest.raises(
        sqlite3.OperationalError,
        match="forced commit failure"
    ):

        with manager.write_transaction():

            insert(connection, "discarded")

    assert connection.commit_calls == 1
    assert connection.rollback_calls == 1
    assert connection.close_calls == 1

    assert_closed(connection)


def test_deferred_foreign_key_commit_failure():

    with closing(
        sqlite3.connect(":memory:")
    ) as connection:

        connection.execute(
            "PRAGMA foreign_keys=ON"
        )

        connection.execute(
            "CREATE TABLE parent ("
            "id INTEGER PRIMARY KEY)"
        )

        connection.execute(
            "CREATE TABLE child ("
            "id INTEGER PRIMARY KEY, "
            "parent_id INTEGER NOT NULL, "
            "FOREIGN KEY(parent_id) "
            "REFERENCES parent(id) "
            "DEFERRABLE INITIALLY DEFERRED)"
        )

        connection.commit()

        with pytest.raises(sqlite3.IntegrityError):

            with manager.write_transaction(connection):

                connection.execute(
                    "INSERT INTO parent VALUES (1)"
                )

                connection.execute(
                    "INSERT INTO child VALUES (1, 999)"
                )

                assert connection.in_transaction

                assert connection.execute(
                    "SELECT COUNT(*) FROM child"
                ).fetchone()[0] == 1

        assert not connection.in_transaction

        assert connection.execute(
            "SELECT COUNT(*) FROM parent"
        ).fetchone()[0] == 0

        assert connection.execute(
            "SELECT COUNT(*) FROM child"
        ).fetchone()[0] == 0

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchall() == [("ok",)]


def test_real_commit_lock_failure(tmp_path):

    path = tmp_path / "commit_lock.db"

    with closing(
        sqlite3.connect(path, timeout=0.05)
    ) as writer:

        writer.execute("PRAGMA journal_mode=DELETE")

        writer.execute(
            "CREATE TABLE entries ("
            "id INTEGER PRIMARY KEY, "
            "value TEXT NOT NULL)"
        )

        writer.commit()

        with closing(
            sqlite3.connect(path, timeout=0.05)
        ) as reader:

            reader.execute("BEGIN DEFERRED")

            reader.execute(
                "SELECT * FROM entries"
            ).fetchall()

            try:

                with pytest.raises(
                    sqlite3.OperationalError,
                    match="locked"
                ):

                    with manager.write_transaction(writer):

                        insert(writer, "blocked")

                assert not writer.in_transaction
                assert values(writer) == []

            finally:

                reader.rollback()

        with manager.write_transaction(writer):

            insert(writer, "recovered")

        assert values(writer) == ["recovered"]


@pytest.mark.parametrize(
    "error_type",
    [RuntimeError, ValueError, KeyboardInterrupt]
)
def test_rollback_failure_raises_transaction_error(
    fault_connection,
    error_type
):

    connection = fault_connection

    connection.fail_rollback = True

    try:

        with pytest.raises(
            manager.TransactionError,
            match="Transaction rollback failed"
        ) as captured:

            with manager.write_transaction(connection):

                insert(connection, "uncommitted")

                raise error_type("original failure")

        assert isinstance(
            captured.value.__cause__,
            sqlite3.OperationalError
        )

        assert str(
            captured.value.__cause__
        ) == "forced rollback failure"

        assert connection.rollback_calls == 1
        assert connection.commit_calls == 0
        assert connection.close_calls == 0

        assert connection.in_transaction

    finally:

        connection.fail_rollback = False
        connection.rollback()

    assert values(connection) == []


def test_rollback_failure_preserves_error_chain(
    fault_connection
):

    connection = fault_connection

    original = RuntimeError("original body error")

    connection.fail_rollback = True

    try:

        with pytest.raises(
            manager.TransactionError
        ) as captured:

            with manager.write_transaction(connection):

                insert(connection, "temporary")

                raise original

        rollback_error = captured.value.__cause__

        assert isinstance(
            rollback_error,
            sqlite3.OperationalError
        )

        assert rollback_error.__context__ is original

    finally:

        connection.fail_rollback = False
        connection.rollback()

    assert values(connection) == []


def test_commit_and_rollback_failure(
    fault_connection
):

    connection = fault_connection

    connection.fail_commit = True
    connection.fail_rollback = True

    try:

        with pytest.raises(
            manager.TransactionError,
            match="Transaction rollback failed"
        ) as captured:

            with manager.write_transaction(connection):

                insert(connection, "uncommitted")

        rollback_error = captured.value.__cause__
        commit_error = rollback_error.__context__

        assert isinstance(
            rollback_error,
            sqlite3.OperationalError
        )

        assert isinstance(
            commit_error,
            sqlite3.OperationalError
        )

        assert str(commit_error) == (
            "forced commit failure"
        )

        assert connection.commit_calls == 1
        assert connection.rollback_calls == 1
        assert connection.in_transaction

    finally:

        connection.fail_commit = False
        connection.fail_rollback = False
        connection.rollback()

    assert values(connection) == []


def test_owned_rollback_failure_still_closes(
    fault_connection,
    monkeypatch
):

    connection = fault_connection

    connection.fail_rollback = True

    monkeypatch.setattr(
        manager,
        "db",
        lambda: connection
    )

    with pytest.raises(manager.TransactionError):

        with manager.write_transaction():

            insert(connection, "uncommitted")

            raise RuntimeError("body failure")

    assert connection.rollback_calls == 1
    assert connection.close_calls == 1

    assert_closed(connection)


def test_owned_double_failure_still_closes(
    fault_connection,
    monkeypatch
):

    connection = fault_connection

    connection.fail_commit = True
    connection.fail_rollback = True

    monkeypatch.setattr(
        manager,
        "db",
        lambda: connection
    )

    with pytest.raises(manager.TransactionError):

        with manager.write_transaction():

            insert(connection, "uncommitted")

    assert connection.commit_calls == 1
    assert connection.rollback_calls == 1
    assert connection.close_calls == 1

    assert_closed(connection)


def test_original_body_error_propagates(
    fault_connection
):

    connection = fault_connection

    original = ValueError("original operation failure")

    with pytest.raises(ValueError) as captured:

        with manager.write_transaction(connection):

            insert(connection, "temporary")

            raise original

    assert captured.value is original

    assert connection.commit_calls == 0
    assert connection.rollback_calls == 1

    assert not connection.in_transaction
    assert values(connection) == []
