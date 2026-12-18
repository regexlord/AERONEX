import pytest

from backend.database.provider import sqlite3
from backend.permissions.record_identity import (
    install_record_identity_protection,
)
from backend.permissions.branch_identity import (
    BranchIdentity,
    BranchIdentityError,
    resolve_branch_identity,
    branch_identity_state,
)
from backend.permissions.identity_lifecycle import (
    IdentityLifecycleError,
)

pytestmark = pytest.mark.security


@pytest.fixture(params=[False, True])
def connection(request):
    c = sqlite3.connect(":memory:")
    c.execute("PRAGMA foreign_keys=ON")
    c.execute(
        "PRAGMA recursive_triggers="
        + ("ON" if request.param else "OFF")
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
            (2,"ROOT-02","topic"),
            (42,"ROOT-01-02","document"),
        ],
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")
    install_record_identity_protection(c)
    c.commit()
    c.execute("BEGIN IMMEDIATE")

    try:
        yield c
    finally:
        c.close()


def test_resolve_existing_branch(connection):
    identity = resolve_branch_identity(
        connection,"ROOT-01"
    )

    assert identity == BranchIdentity(1,"ROOT-01")
    assert branch_identity_state(
        connection,identity
    ) == "ACTIVE"


@pytest.mark.parametrize(
    "code",
    ["MISSING","ROOT-01-02","ROOT-03"],
)
def test_missing_or_non_topic(connection,code):
    with pytest.raises(BranchIdentityError):
        resolve_branch_identity(connection,code)


@pytest.mark.parametrize(
    "code",
    [None,42,True,"","root-01"," ROOT-01",
     "ROOT-01 ","ROOT--01","ROOT_01","ROOT-%",
     "ROOT-" + "A"*513],
)
def test_invalid_branch_code(connection,code):
    with pytest.raises(ValueError):
        resolve_branch_identity(connection,code)


@pytest.mark.parametrize(
    "record_id",
    [None,True,False,0,-1,"1",1.0,2**63],
)
def test_invalid_identity(record_id):
    with pytest.raises(ValueError):
        BranchIdentity(record_id,"ROOT-01")


def test_duplicate_topic_rejected(connection):
    connection.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    )

    with pytest.raises(BranchIdentityError):
        resolve_branch_identity(connection,"ROOT-01")


def test_case_variant_duplicate_rejected(connection):
    connection.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('root-01','topic')"
    )

    with pytest.raises(BranchIdentityError):
        resolve_branch_identity(connection,"ROOT-01")


def test_noncanonical_topic_rejected(connection):
    connection.execute(
        "UPDATE records SET code='root-01' WHERE id=1"
    )

    with pytest.raises(BranchIdentityError):
        resolve_branch_identity(connection,"ROOT-01")


def test_same_code_document_not_ambiguous(connection):
    connection.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','document')"
    )

    assert resolve_branch_identity(
        connection,"ROOT-01"
    ).record_id == 1


def test_retired_branch(connection):
    identity = resolve_branch_identity(
        connection,"ROOT-01"
    )

    connection.execute("DELETE FROM records WHERE id=1")

    assert branch_identity_state(
        connection,identity
    ) == "RETIRED"


def test_recreated_branch_has_new_identity(connection):
    old = resolve_branch_identity(
        connection,"ROOT-01"
    )

    connection.execute("DELETE FROM records WHERE id=1")

    connection.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    )

    new = resolve_branch_identity(
        connection,"ROOT-01"
    )

    assert new.record_id != old.record_id
    assert new.code == old.code

    assert branch_identity_state(
        connection,old
    ) == "RETIRED"

    assert branch_identity_state(
        connection,new
    ) == "ACTIVE"


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE records SET code='ROOT-03' WHERE id=1",
        "UPDATE records SET kind='document' WHERE id=1",
    ],
)
def test_changed_branch_attributes(connection,statement):
    identity = resolve_branch_identity(
        connection,"ROOT-01"
    )

    connection.execute(statement)

    with pytest.raises(BranchIdentityError):
        branch_identity_state(connection,identity)


def test_unknown_identity(connection):
    with pytest.raises(BranchIdentityError):
        branch_identity_state(
            connection,
            BranchIdentity(999,"ROOT-01"),
        )


def test_mismatched_identity(connection):
    with pytest.raises(BranchIdentityError):
        branch_identity_state(
            connection,
            BranchIdentity(2,"ROOT-01"),
        )


def test_ambiguous_bound_branch(connection):
    identity = resolve_branch_identity(
        connection,"ROOT-01"
    )

    connection.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    )

    with pytest.raises(BranchIdentityError):
        branch_identity_state(connection,identity)


def test_normal_title_update(connection):
    identity = resolve_branch_identity(
        connection,"ROOT-01"
    )

    connection.execute(
        "UPDATE records SET title='New title' WHERE id=1"
    )

    assert branch_identity_state(
        connection,identity
    ) == "ACTIVE"


def test_rollback_restores_branch(connection):
    identity = resolve_branch_identity(
        connection,"ROOT-01"
    )

    connection.execute("DELETE FROM records WHERE id=1")

    assert branch_identity_state(
        connection,identity
    ) == "RETIRED"

    connection.rollback()
    connection.execute("BEGIN")

    assert branch_identity_state(
        connection,identity
    ) == "ACTIVE"


def test_committed_retirement(connection):
    identity = resolve_branch_identity(
        connection,"ROOT-01"
    )

    connection.execute("DELETE FROM records WHERE id=1")
    connection.commit()
    connection.execute("BEGIN")

    assert branch_identity_state(
        connection,identity
    ) == "RETIRED"


def test_read_only_resolution(connection):
    connection.rollback()
    connection.execute("PRAGMA query_only=ON")
    connection.execute("BEGIN")

    identity = resolve_branch_identity(
        connection,"ROOT-01"
    )

    assert branch_identity_state(
        connection,identity
    ) == "ACTIVE"


def test_no_read_side_effects(connection):
    before = connection.total_changes

    identity = resolve_branch_identity(
        connection,"ROOT-01"
    )

    branch_identity_state(connection,identity)

    assert connection.total_changes == before


def test_unregistered_active_record(connection):
    connection.execute(
        "DROP TRIGGER records_identity_register"
    )

    connection.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-03','topic')"
    )

    with pytest.raises(IdentityLifecycleError):
        resolve_branch_identity(connection,"ROOT-03")


def test_database_integrity(connection):
    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
