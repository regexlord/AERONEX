import pytest

from backend.database.provider import sqlite3

from backend.permissions.record_identity import (
    install_record_identity_protection,
    record_identity_state,
    verify_record_identity_registry,
)

from backend.permissions.record_id_allocator import (
    MAX_RECORD_ID,
    RecordAllocationError,
    RecordIDExhausted,
    next_record_id,
    create_record_with_identity,
)


pytestmark = pytest.mark.security


@pytest.fixture(params=[0, 1])
def database(request):

    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row

    c.execute("PRAGMA foreign_keys=ON")

    c.execute(
        "PRAGMA recursive_triggers="
        + str(request.param)
    )

    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "CREATE TABLE records("
        "id INTEGER PRIMARY KEY,"
        "code TEXT,title TEXT,kind TEXT,"
        "platform TEXT,part TEXT,"
        "restricted INTEGER,"
        "filename TEXT,stored TEXT)"
    )

    install_record_identity_protection(c)

    try:
        yield c
    finally:
        if c.in_transaction:
            c.rollback()
        c.close()


def create(c, title="Record", **kwargs):

    values = {
        "code": "ROOT",
        "title": title,
        "kind": "document",
    }

    values.update(kwargs)

    return create_record_with_identity(
        c, **values
    )


def identities(c):

    return tuple(
        row[0]
        for row in c.execute(
            "SELECT record_id "
            "FROM record_identity_registry "
            "ORDER BY record_id"
        )
    )


def test_empty_registry(database):

    assert next_record_id(database) == 1
    assert identities(database) == ()


@pytest.mark.parametrize("count", [1, 2, 10, 100])
def test_sequential_allocation(database, count):

    for expected in range(1, count + 1):

        assert create(database) == expected

        assert record_identity_state(
            database, expected
        ) == "ACTIVE"

    assert identities(database) == tuple(
        range(1, count + 1)
    )


@pytest.mark.parametrize(
    "deleted",
    [(1,), (2,), (3,), (1, 2, 3)],
)
def test_deleted_id_not_reused(database, deleted):

    for _ in range(3):
        create(database)

    for record_id in deleted:

        database.execute(
            "DELETE FROM records WHERE id=?",
            (record_id,),
        )

        assert record_identity_state(
            database, record_id
        ) == "RETIRED"

    assert create(database) == 4

    assert identities(database) == (1, 2, 3, 4)


@pytest.mark.parametrize(
    "historical_id",
    [10, 1000, 1000000, 2147483648],
)
def test_sparse_history(database, historical_id):

    database.execute(
        "INSERT INTO records(id,title) VALUES(?,?)",
        (historical_id, "Historical"),
    )

    database.execute(
        "DELETE FROM records WHERE id=?",
        (historical_id,),
    )

    assert create(database) == historical_id + 1


def test_candidate_does_not_reserve(database):

    assert next_record_id(database) == 1
    assert next_record_id(database) == 1

    assert identities(database) == ()

    assert create(database) == 1


def test_file_metadata_preservation(database):

    record_id = create(
        database,
        title="Manual",
        code="ROOT-01",
        kind="document",
        platform="Aircraft",
        part="Engine",
        restricted=1,
        filename="manual.pdf",
        stored="stored.pdf",
    )

    row = database.execute(
        "SELECT * FROM records WHERE id=?",
        (record_id,),
    ).fetchone()

    assert tuple(row) == (
        record_id,
        "ROOT-01",
        "Manual",
        "document",
        "Aircraft",
        "Engine",
        1,
        "manual.pdf",
        "stored.pdf",
    )


def test_caller_rollback(database):

    database.commit()
    database.execute("BEGIN IMMEDIATE")

    assert create(database) == 1

    database.rollback()
    database.execute("BEGIN IMMEDIATE")

    assert identities(database) == ()

    assert create(database) == 1


def test_committed_identity_retirement(database):

    assert create(database) == 1

    database.commit()
    database.execute("BEGIN IMMEDIATE")

    database.execute(
        "DELETE FROM records WHERE id=1"
    )

    database.commit()
    database.execute("BEGIN IMMEDIATE")

    assert create(database) == 2

    assert record_identity_state(
        database, 1
    ) == "RETIRED"


def test_failed_insert_rollback(database):

    database.execute(
        "CREATE TRIGGER reject_record "
        "BEFORE INSERT ON records "
        "WHEN NEW.title='Rejected' "
        "BEGIN "
        "SELECT RAISE(ABORT,'Rejected record'); "
        "END"
    )

    with pytest.raises(sqlite3.IntegrityError):
        create(database, "Rejected")

    assert identities(database) == ()

    assert create(database, "Accepted") == 1


def test_missing_registration_rollback(database):

    database.execute(
        "DROP TRIGGER records_identity_register"
    )

    database.execute(
        "CREATE TRIGGER records_identity_register "
        "AFTER INSERT ON records "
        "BEGIN SELECT 1; END"
    )

    with pytest.raises(Exception):
        create(database)

    assert database.execute(
        "SELECT COUNT(*) FROM records"
    ).fetchone()[0] == 0

    assert identities(database) == ()


@pytest.mark.parametrize(
    "trigger",
    [
        "record_identity_registry_no_update",
        "record_identity_registry_no_delete",
        "record_identity_registry_no_replace",
        "records_identity_insert_guard",
        "records_identity_register",
        "records_identity_update_guard",
    ],
)
def test_missing_trigger_rejected(database, trigger):

    database.execute(
        "DROP TRIGGER " + trigger
    )

    with pytest.raises(RecordAllocationError):
        create(database)

    assert identities(database) == ()


def test_missing_registry_rejected(database):

    database.execute(
        "DROP TABLE record_identity_registry"
    )

    with pytest.raises(RecordAllocationError):
        create(database)


def test_unregistered_active_record(database):

    database.execute(
        "DROP TRIGGER records_identity_register"
    )

    database.execute(
        "INSERT INTO records(id,title) "
        "VALUES(100,'Unregistered')"
    )

    database.execute(
        "CREATE TRIGGER records_identity_register "
        "AFTER INSERT ON records "
        "BEGIN SELECT 1; END"
    )

    with pytest.raises(Exception):
        next_record_id(database)


@pytest.mark.parametrize(
    "table",
    ["records", "record_identity_registry"],
)
def test_temp_shadow_rejected(database, table):

    database.execute(
        "CREATE TEMP TABLE " + table + "(id INTEGER)"
    )

    with pytest.raises(RecordAllocationError):
        create(database)


def test_attached_database_rejected(database):

    database.execute(
        "ATTACH DATABASE ':memory:' AS extra"
    )

    with pytest.raises(RecordAllocationError):
        create(database)


def test_no_transaction_rejected(database):

    database.commit()

    with pytest.raises(Exception):
        create(database)


def test_foreign_keys_disabled_rejected(database):

    database.commit()

    database.execute("PRAGMA foreign_keys=OFF")
    database.execute("BEGIN IMMEDIATE")

    with pytest.raises(Exception):
        create(database)


def test_query_only_rejected(database):

    database.execute("PRAGMA query_only=ON")

    try:

        with pytest.raises(Exception):
            create(database)

    finally:

        database.execute("PRAGMA query_only=OFF")


@pytest.mark.parametrize("retired", [False, True])
def test_maximum_id_exhaustion(database, retired):

    database.execute(
        "INSERT INTO records(id,title) VALUES(?,?)",
        (MAX_RECORD_ID, "Maximum"),
    )

    if retired:

        database.execute(
            "DELETE FROM records WHERE id=?",
            (MAX_RECORD_ID,),
        )

    before = identities(database)

    with pytest.raises(RecordIDExhausted):
        create(database)

    assert identities(database) == before


def test_last_available_id(database):

    database.execute(
        "INSERT INTO records(id,title) VALUES(?,?)",
        (MAX_RECORD_ID - 1, "Penultimate"),
    )

    assert create(database) == MAX_RECORD_ID

    with pytest.raises(RecordIDExhausted):
        create(database)


def test_explicit_reuse_still_blocked(database):

    assert create(database) == 1

    database.execute(
        "DELETE FROM records WHERE id=1"
    )

    with pytest.raises(sqlite3.IntegrityError):

        database.execute(
            "INSERT INTO records(id,title) "
            "VALUES(1,'Reuse')"
        )

    assert create(database) == 2


def test_registry_integrity(database):

    for _ in range(10):
        create(database)

    database.execute(
        "DELETE FROM records WHERE id IN (2,5,10)"
    )

    assert create(database) == 11

    assert verify_record_identity_registry(database)

    assert database.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert database.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
