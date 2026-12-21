import pytest

from backend.database.provider import sqlite3
from backend.permissions.record_identity import (
    install_record_identity_protection,
    verify_record_identity_registry,
    record_identity_state,
)
from backend.permissions.identity_lifecycle import (
    IdentityLifecycleError,
)
from backend.permissions.department_repository import (
    DepartmentPersistenceError,
)

pytestmark = pytest.mark.security


def setup_connection(*, install=True, recursive=False):
    c = sqlite3.connect(":memory:")

    c.execute("PRAGMA foreign_keys=ON")
    c.execute(
        "PRAGMA recursive_triggers="
        + ("ON" if recursive else "OFF")
    )

    c.execute('''
        CREATE TABLE records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT NOT NULL,
            kind TEXT NOT NULL,
            title TEXT NOT NULL DEFAULT ''
        )
    ''')

    c.executemany(
        "INSERT INTO records(id,code,kind) VALUES (?,?,?)",
        [
            (1,"ROOT-01","topic"),
            (42,"ROOT-01-02","document"),
        ],
    )

    c.commit()

    if install:
        c.execute("BEGIN IMMEDIATE")
        install_record_identity_protection(c)
        c.commit()

    return c


@pytest.fixture(params=[False,True])
def connection(request):
    c = setup_connection(recursive=request.param)

    try:
        yield c
    finally:
        c.close()


def add_record(
    c, code="ROOT-02", kind="topic",
    record_id=None, operation="INSERT",
):
    return c.execute(
        f"{operation} INTO records "
        "(id,code,kind) VALUES (?,?,?)",
        (record_id,code,kind),
    ).lastrowid


def test_existing_records_registered(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    assert record_identity_state(c,1)=="ACTIVE"
    assert record_identity_state(c,42)=="ACTIVE"
    assert record_identity_state(c,99)=="UNKNOWN"
    assert verify_record_identity_registry(c)


def test_automatic_identity_registration(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    identity = add_record(c)

    assert identity>42
    assert record_identity_state(c,identity)=="ACTIVE"


def test_explicit_identity_registration(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    assert add_record(c,record_id=100)==100
    assert record_identity_state(c,100)=="ACTIVE"


@pytest.mark.parametrize("identity",[0,-1,-100])
def test_invalid_record_identity(connection,identity):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        add_record(c,record_id=identity)


@pytest.mark.parametrize(
    "operation",
    [
        "INSERT",
        "INSERT OR REPLACE",
        "INSERT OR IGNORE",
        "INSERT OR FAIL",
    ],
)
def test_active_identity_reuse(connection,operation):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        add_record(
            c,record_id=42,operation=operation
        )

    assert c.execute(
        "SELECT code FROM records WHERE id=42"
    ).fetchone()[0]=="ROOT-01-02"


@pytest.mark.parametrize(
    "operation",
    [
        "INSERT",
        "INSERT OR REPLACE",
        "INSERT OR IGNORE",
        "INSERT OR FAIL",
    ],
)
def test_retired_identity_reuse(connection,operation):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    c.execute("DELETE FROM records WHERE id=42")

    assert record_identity_state(c,42)=="RETIRED"

    with pytest.raises(sqlite3.IntegrityError):
        add_record(
            c,record_id=42,operation=operation
        )

    assert record_identity_state(c,42)=="RETIRED"


def test_branch_code_reuse_with_new_identity(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    c.execute("DELETE FROM records WHERE id=1")

    new_id = add_record(c,code="ROOT-01")

    assert new_id!=1
    assert record_identity_state(c,1)=="RETIRED"
    assert record_identity_state(c,new_id)=="ACTIVE"


@pytest.mark.parametrize(
    "operation",
    ["UPDATE","UPDATE OR REPLACE","UPDATE OR IGNORE"],
)
@pytest.mark.parametrize("identity",[1,99,0,-1])
def test_identity_update_rejected(
    connection,operation,identity
):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            f"{operation} records SET id=? WHERE id=42",
            (identity,),
        )

    assert record_identity_state(c,42)=="ACTIVE"


@pytest.mark.parametrize("alias",["rowid","_rowid_","oid"])
def test_rowid_alias_update_rejected(connection,alias):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            f"UPDATE records SET {alias}=99 WHERE id=42"
        )


def test_normal_metadata_update(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "UPDATE records SET title='Updated title' "
        "WHERE id=42"
    )

    assert record_identity_state(c,42)=="ACTIVE"

    assert c.execute(
        "SELECT title FROM records WHERE id=42"
    ).fetchone()[0]=="Updated title"


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM record_identity_registry",
        "UPDATE record_identity_registry SET record_id=99",
        "INSERT OR REPLACE INTO record_identity_registry "
        "VALUES (42)",
        "INSERT OR IGNORE INTO record_identity_registry "
        "VALUES (42)",
    ],
)
def test_registry_immutability(connection,statement):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(statement)

    assert verify_record_identity_registry(c)


def test_insert_rollback(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    identity = add_record(c)

    assert record_identity_state(c,identity)=="ACTIVE"

    c.rollback()
    c.execute("BEGIN IMMEDIATE")

    assert record_identity_state(c,identity)=="UNKNOWN"


def test_delete_rollback(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    c.execute("DELETE FROM records WHERE id=42")

    assert record_identity_state(c,42)=="RETIRED"

    c.rollback()
    c.execute("BEGIN IMMEDIATE")

    assert record_identity_state(c,42)=="ACTIVE"


def test_committed_retirement(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    c.execute("DELETE FROM records WHERE id=42")
    c.commit()

    c.execute("BEGIN IMMEDIATE")

    assert record_identity_state(c,42)=="RETIRED"

    with pytest.raises(sqlite3.IntegrityError):
        add_record(c,record_id=42)


def test_sequence_reset_cannot_reuse_identity(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    c.execute("DELETE FROM records WHERE id=42")

    c.execute(
        "UPDATE sqlite_sequence SET seq=41 "
        "WHERE name='records'"
    )

    with pytest.raises(sqlite3.IntegrityError):
        add_record(c)

    assert record_identity_state(c,42)=="RETIRED"


@pytest.mark.parametrize(
    "identity",
    [None,True,False,0,-1,"42",42.0,2**63],
)
def test_invalid_identity_query(connection,identity):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(IdentityLifecycleError):
        record_identity_state(c,identity)


def test_read_only_verification(connection):
    c = connection
    c.execute("PRAGMA query_only=ON")
    c.execute("BEGIN")

    assert verify_record_identity_registry(c)
    assert record_identity_state(c,42)=="ACTIVE"


def test_installation_requires_transaction():
    c = setup_connection(install=False)

    try:
        with pytest.raises(DepartmentPersistenceError):
            install_record_identity_protection(c)
    finally:
        c.close()


def test_installation_requires_foreign_keys():
    c = setup_connection(install=False)

    try:
        c.execute("PRAGMA foreign_keys=OFF")
        c.execute("BEGIN IMMEDIATE")

        with pytest.raises(DepartmentPersistenceError):
            install_record_identity_protection(c)
    finally:
        c.close()


def test_invalid_existing_identity():
    c = setup_connection(install=False)

    try:
        c.execute("BEGIN IMMEDIATE")

        add_record(c,record_id=-1)

        with pytest.raises(IdentityLifecycleError):
            install_record_identity_protection(c)

        assert c.execute(
            "SELECT COUNT(*) FROM sqlite_master "
            "WHERE name='record_identity_registry'"
        ).fetchone()[0]==0
    finally:
        c.close()


def test_invalid_record_schema():
    c = sqlite3.connect(":memory:")

    try:
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("CREATE TABLE records(id TEXT PRIMARY KEY)")
        c.commit()
        c.execute("BEGIN IMMEDIATE")

        with pytest.raises(IdentityLifecycleError):
            install_record_identity_protection(c)
    finally:
        c.close()


def test_installation_rollback():
    c = setup_connection(install=False)

    try:
        c.execute("BEGIN IMMEDIATE")
        install_record_identity_protection(c)
        c.rollback()

        assert c.execute(
            "SELECT COUNT(*) FROM sqlite_master "
            "WHERE name='record_identity_registry'"
        ).fetchone()[0]==0
    finally:
        c.close()


def test_database_integrity(connection):
    c = connection

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]=="ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()==[]
