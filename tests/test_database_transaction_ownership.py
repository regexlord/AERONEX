from backend.database.provider import sqlite3
from contextlib import closing

import pytest

import backend.database.transactions as manager

from backend.database.db import db


pytestmark = pytest.mark.unit


@pytest.fixture
def database_path(tmp_path):

    path = tmp_path / "ownership.db"

    with db(path) as connection:

        connection.execute(
            "CREATE TABLE entries ("
            "id INTEGER PRIMARY KEY, "
            "value TEXT NOT NULL)"
        )

    return path


@pytest.fixture
def owned_factory(database_path, monkeypatch):

    connections = []

    def factory():

        connection = db(database_path)

        connections.append(connection)

        return connection

    monkeypatch.setattr(manager, "db", factory)

    return connections


def insert(connection, value):

    connection.execute(
        "INSERT INTO entries(value) VALUES (?)",
        (value,)
    )


def stored_values(database_path):

    with closing(
        sqlite3.connect(database_path)
    ) as connection:

        return [
            row[0]
            for row in connection.execute(
                "SELECT value FROM entries ORDER BY id"
            ).fetchall()
        ]


def assert_closed(connection):

    with pytest.raises(sqlite3.ProgrammingError):

        connection.execute("SELECT 1")


def assert_open(connection):

    assert connection.execute(
        "SELECT 1"
    ).fetchone()[0] == 1


@pytest.mark.parametrize(
    "transaction_function",
    [
        manager.transaction,
        manager.write_transaction,
        manager.read_transaction
    ]
)
def test_owned_connection_closed_after_success(
    owned_factory,
    transaction_function
):

    with transaction_function() as connection:

        assert_open(connection)

        assert connection.in_transaction

    assert len(owned_factory) == 1

    assert_closed(owned_factory[0])


def test_owned_write_commits_before_close(
    database_path,
    owned_factory
):

    with manager.write_transaction() as connection:

        insert(connection, "committed")

    assert_closed(connection)

    assert stored_values(database_path) == [
        "committed"
    ]


@pytest.mark.parametrize(
    "error_type",
    [
        RuntimeError,
        ValueError,
        KeyboardInterrupt,
        SystemExit
    ]
)
def test_owned_connection_closed_after_failure(
    database_path,
    owned_factory,
    error_type
):

    with pytest.raises(error_type):

        with manager.write_transaction() as connection:

            insert(connection, "discarded")

            raise error_type("forced failure")

    assert len(owned_factory) == 1

    assert_closed(owned_factory[0])

    assert stored_values(database_path) == []


@pytest.mark.parametrize(
    "transaction_function",
    [
        manager.transaction,
        manager.write_transaction,
        manager.read_transaction
    ]
)
def test_borrowed_connection_remains_open_after_success(
    database_path,
    transaction_function
):

    with closing(db(database_path)) as connection:

        with transaction_function(connection) as active:

            assert active is connection

        assert_open(connection)

        assert not connection.in_transaction


@pytest.mark.parametrize(
    "error_type",
    [
        RuntimeError,
        KeyboardInterrupt,
        SystemExit
    ]
)
def test_borrowed_connection_remains_open_after_failure(
    database_path,
    error_type
):

    with closing(db(database_path)) as connection:

        with pytest.raises(error_type):

            with manager.write_transaction(connection):

                insert(connection, "discarded")

                raise error_type("forced failure")

        assert_open(connection)

        assert not connection.in_transaction

        assert stored_values(database_path) == []


def test_borrowed_connection_does_not_call_factory(
    database_path,
    monkeypatch
):

    def forbidden_factory():

        pytest.fail("Unexpected connection creation")

    monkeypatch.setattr(
        manager,
        "db",
        forbidden_factory
    )

    with closing(db(database_path)) as connection:

        with manager.write_transaction(connection):

            insert(connection, "borrowed")

        assert_open(connection)

    assert stored_values(database_path) == [
        "borrowed"
    ]


@pytest.mark.parametrize(
    "mode",
    ["INVALID", None, 123]
)
def test_invalid_mode_does_not_open_connection(
    owned_factory,
    mode
):

    with pytest.raises(ValueError):

        with manager.transaction(mode=mode):

            pytest.fail("Invalid mode accepted")

    assert owned_factory == []


def test_connection_factory_failure_propagates(
    monkeypatch
):

    original_error = sqlite3.OperationalError(
        "forced connection failure"
    )

    def failing_factory():

        raise original_error

    monkeypatch.setattr(
        manager,
        "db",
        failing_factory
    )

    with pytest.raises(
        sqlite3.OperationalError
    ) as captured:

        with manager.write_transaction():

            pytest.fail("Unexpected transaction")

    assert captured.value is original_error


def test_borrowed_active_transaction_preserved(
    database_path
):

    with closing(db(database_path)) as connection:

        insert(connection, "caller-owned")

        assert connection.in_transaction

        with pytest.raises(
            manager.ActiveTransactionError
        ):

            with manager.write_transaction(connection):

                pytest.fail("Active transaction accepted")

        assert_open(connection)

        assert connection.in_transaction

        assert connection.execute(
            "SELECT COUNT(*) FROM entries"
        ).fetchone()[0] == 1

        connection.rollback()

    assert stored_values(database_path) == []


def test_owned_active_connection_closed_on_rejection(
    database_path,
    monkeypatch
):

    connection = db(database_path)

    try:

        insert(connection, "uncommitted")

        assert connection.in_transaction

        monkeypatch.setattr(
            manager,
            "db",
            lambda: connection
        )

        with pytest.raises(
            manager.ActiveTransactionError
        ):

            with manager.write_transaction():

                pytest.fail("Active transaction accepted")

        assert_closed(connection)

        assert stored_values(database_path) == []

    finally:

        connection.close()


def test_independent_owned_connections(
    owned_factory
):

    with manager.write_transaction() as first:

        assert_open(first)

    with manager.write_transaction() as second:

        assert_open(second)

    assert first is not second

    assert len(owned_factory) == 2

    assert_closed(first)

    assert_closed(second)


def test_owned_connection_releases_database_file(
    database_path,
    owned_factory
):

    with manager.write_transaction() as connection:

        insert(connection, "committed")

    assert_closed(connection)

    renamed = database_path.with_name(
        "ownership_renamed.db"
    )

    database_path.rename(renamed)

    assert renamed.is_file()

    assert not database_path.exists()

    assert stored_values(renamed) == [
        "committed"
    ]


def test_owned_failure_releases_database_file(
    database_path,
    owned_factory
):

    with pytest.raises(RuntimeError):

        with manager.write_transaction() as connection:

            insert(connection, "discarded")

            raise RuntimeError("forced failure")

    assert_closed(connection)

    renamed = database_path.with_name(
        "ownership_rollback.db"
    )

    database_path.rename(renamed)

    assert renamed.is_file()

    assert stored_values(renamed) == []


def test_borrowed_connection_with_outer_context(
    database_path
):

    with db(database_path) as connection:

        with manager.write_transaction(connection):

            insert(connection, "first")

        assert_open(connection)

        with manager.write_transaction(connection):

            insert(connection, "second")

        assert_open(connection)

    assert_closed(connection)

    assert stored_values(database_path) == [
        "first", "second"
    ]


def test_repeated_owned_transactions_release_connections(
    database_path,
    owned_factory
):

    for index in range(20):

        with manager.write_transaction() as connection:

            insert(connection, str(index))

    assert len(owned_factory) == 20

    for connection in owned_factory:

        assert_closed(connection)

    assert stored_values(database_path) == [
        str(index) for index in range(20)
    ]
