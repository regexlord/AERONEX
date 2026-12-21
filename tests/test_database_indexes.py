from backend.database.provider import sqlite3
from backend.database.dump import iter_sql_dump
from dataclasses import FrozenInstanceError

import pytest

from backend.database.indexes import (
    INDEX_POLICY_VERSION,
    IndexManagementError,
    IndexDefinitionError,
    get_index_definitions,
    inspect_indexes,
    get_index_status,
    require_indexes,
    ensure_indexes,
    install_indexes,
)

from backend.database.transactions import (
    write_transaction,
    read_transaction,
    ActiveTransactionError,
)

from backend.database.runtime_safety import (
    UnsafeConnectionStateError,
)

pytestmark = pytest.mark.integration

INDEX_NAMES = tuple(
    item.name for item in get_index_definitions()
)


def inventory(connection):
    return [
        tuple(row)
        for row in connection.execute(
            "SELECT name,tbl_name,sql "
            "FROM sqlite_master "
            "WHERE type='index' ORDER BY name"
        )
    ]


def assert_integrity(connection):
    assert [
        tuple(row)
        for row in connection.execute(
            "PRAGMA integrity_check"
        )
    ] == [("ok",)]

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()


def test_index_policy():
    definitions = get_index_definitions()

    assert INDEX_POLICY_VERSION == "1.0.0"
    assert isinstance(definitions, tuple)
    assert len(definitions) == 8
    assert len(set(INDEX_NAMES)) == 8


@pytest.mark.parametrize(
    "definition",
    get_index_definitions()
)
def test_definition_contract(definition):
    assert definition.name.startswith("idx_")
    assert definition.sql.startswith("CREATE INDEX ")
    assert definition.table in {
        "records",
        "users",
        "user_permissions",
        "s1000d_publication_items",
    }

    with pytest.raises(FrozenInstanceError):
        definition.name = "changed"


def test_initial_index_status(isolated_connection):
    connection = isolated_connection
    status = get_index_status(connection)

    assert status["expected"] == 8
    assert status["present"] == 0
    assert status["missing"] == 8
    assert status["mismatched"] == 0
    assert status["ready"] is False


def test_inspection_is_read_only(isolated_connection):
    connection = isolated_connection
    before = inventory(connection)

    with read_transaction(connection):
        assert len(inspect_indexes(connection)) == 8
        assert not get_index_status(connection)["ready"]

    assert inventory(connection) == before


def test_require_missing_indexes(isolated_connection):
    with pytest.raises(IndexManagementError):
        require_indexes(isolated_connection)


def test_install_all_indexes(isolated_connection):
    connection = isolated_connection

    assert install_indexes(connection) == INDEX_NAMES

    status = require_indexes(connection)

    assert status["ready"]
    assert status["present"] == 8
    assert status["missing"] == 0
    assert status["mismatched"] == 0
    assert not connection.in_transaction

    assert_integrity(connection)


def test_install_idempotency(isolated_connection):
    connection = isolated_connection

    install_indexes(connection)
    before = inventory(connection)

    assert install_indexes(connection) == ()
    assert inventory(connection) == before


def test_active_transaction_required(isolated_connection):
    connection = isolated_connection

    with pytest.raises(IndexManagementError):
        ensure_indexes(connection)

    assert get_index_status(connection)["missing"] == 8


def test_borrowed_transaction_commit(isolated_connection):
    connection = isolated_connection

    with write_transaction(connection):
        assert ensure_indexes(connection) == INDEX_NAMES
        assert connection.in_transaction

    assert require_indexes(connection)["ready"]


def test_borrowed_transaction_rollback(isolated_connection):
    connection = isolated_connection
    before = inventory(connection)

    with pytest.raises(ValueError):
        with write_transaction(connection):
            ensure_indexes(connection)
            raise ValueError("rollback")

    assert inventory(connection) == before
    assert get_index_status(connection)["missing"] == 8


def test_nested_install_rejected(isolated_connection):
    connection = isolated_connection

    with write_transaction(connection):
        with pytest.raises(ActiveTransactionError):
            install_indexes(connection)

    assert get_index_status(connection)["missing"] == 8


def test_readonly_install_rejected(isolated_connection):
    connection = isolated_connection

    connection.execute("PRAGMA query_only=ON")

    try:
        with pytest.raises(UnsafeConnectionStateError):
            install_indexes(connection)
    finally:
        connection.execute("PRAGMA query_only=OFF")

    assert get_index_status(connection)["missing"] == 8


@pytest.mark.parametrize("name", INDEX_NAMES)
def test_missing_index_recovery(isolated_connection, name):
    connection = isolated_connection

    install_indexes(connection)

    connection.execute("DROP INDEX " + name)
    connection.commit()

    assert get_index_status(connection)["missing"] == 1
    assert install_indexes(connection) == (name,)
    assert require_indexes(connection)["ready"]

    assert_integrity(connection)


@pytest.mark.parametrize("name", INDEX_NAMES)
def test_conflicting_index_rejection(isolated_connection, name):
    connection = isolated_connection

    connection.execute(
        "CREATE INDEX " + name + " ON records(title)"
    )
    connection.commit()

    before = inventory(connection)

    status = get_index_status(connection)

    assert status["mismatched"] == 1
    assert not status["ready"]

    with pytest.raises(IndexDefinitionError):
        install_indexes(connection)

    assert inventory(connection) == before
    assert not connection.in_transaction


def test_existing_indexes_preserved(isolated_connection):
    connection = isolated_connection

    before = set(inventory(connection))

    install_indexes(connection)

    assert before.issubset(set(inventory(connection)))


def test_data_and_schema_version_preserved(isolated_connection):
    connection = isolated_connection

    def data_dump():
        return [
            line
            for line in iter_sql_dump(connection)
            if not line.startswith("CREATE INDEX ")
        ]

    before = data_dump()

    version = connection.execute(
        "PRAGMA user_version"
    ).fetchone()[0]

    install_indexes(connection)

    assert data_dump() == before

    assert connection.execute(
        "PRAGMA user_version"
    ).fetchone()[0] == version

    assert_integrity(connection)


def test_partial_creation_failure_rolls_back(isolated_connection):
    connection = isolated_connection
    before = inventory(connection)

    def authorizer(action, arg1, arg2, database, trigger):

        if (
            action == sqlite3.SQLITE_CREATE_INDEX
            and arg1 == INDEX_NAMES[3]
        ):
            return sqlite3.SQLITE_DENY

        return sqlite3.SQLITE_OK

    connection.set_authorizer(authorizer)

    try:
        with pytest.raises(sqlite3.DatabaseError):
            install_indexes(connection)
    finally:
        connection.set_authorizer(
            lambda *args: sqlite3.SQLITE_OK
        )

    assert inventory(connection) == before
    assert not connection.in_transaction
    assert get_index_status(connection)["missing"] == 8

    assert install_indexes(connection) == INDEX_NAMES
    assert_integrity(connection)
