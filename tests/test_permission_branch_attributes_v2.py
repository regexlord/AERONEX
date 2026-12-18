import pytest

from backend.database.provider import sqlite3

from backend.permissions.record_identity import (
    install_record_identity_protection,
    record_identity_state,
)
from backend.permissions.branch_identity import (
    BranchIdentityError,
)
from backend.permissions.branch_attributes import (
    install_branch_attribute_protection,
    verify_existing_record_attributes,
)


pytestmark = pytest.mark.security


def make_database(recursive=False):
    c = sqlite3.connect(":memory:")
    c.execute("PRAGMA foreign_keys=ON")
    c.execute(
        "PRAGMA recursive_triggers="
        + ("ON" if recursive else "OFF")
    )

    c.execute(
        "CREATE TABLE records("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "code TEXT NOT NULL,"
        "kind TEXT NOT NULL,"
        "title TEXT NOT NULL DEFAULT '')"
    )

    c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT','topic')"
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")
    install_record_identity_protection(c)

    return c


@pytest.fixture(params=[False, True])
def db(request):
    c = make_database(request.param)

    install_branch_attribute_protection(c)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    try:
        yield c
    finally:
        c.close()


def add(c, code, kind="topic"):
    return c.execute(
        "INSERT INTO records(code,kind) VALUES (?,?)",
        (code,kind),
    ).lastrowid


@pytest.mark.parametrize(
    "clause",
    [
        "code='OTHER'",
        "code='root'",
        "code='ROOT-01'",
        "kind='document'",
        "kind='catalog'",
        "kind='image'",
        "kind='aircraft'",
        "kind='component'",
        "code='OTHER',kind='document'",
    ],
)
@pytest.mark.parametrize(
    "operation",
    [
        "UPDATE",
        "UPDATE OR IGNORE",
        "UPDATE OR REPLACE",
    ],
)
def test_attribute_mutation_blocked(db,clause,operation):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            f"{operation} records SET {clause} WHERE id=1"
        )

    assert tuple(db.execute(
        "SELECT code,kind FROM records WHERE id=1"
    ).fetchone()) == ("ROOT","topic")


def test_title_update(db):
    db.execute(
        "UPDATE records SET title='New title' WHERE id=1"
    )

    assert db.execute(
        "SELECT title FROM records WHERE id=1"
    ).fetchone()[0] == "New title"


def test_noop_update(db):
    db.execute(
        "UPDATE records SET code=code,kind=kind WHERE id=1"
    )


def test_document_cannot_become_topic(db):
    record_id = add(db,"ROOT","document")

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "UPDATE records SET kind='topic' WHERE id=?",
            (record_id,),
        )


def test_document_cannot_move(db):
    record_id = add(db,"ROOT","document")
    add(db,"OTHER")

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "UPDATE records SET code='OTHER' WHERE id=?",
            (record_id,),
        )


@pytest.mark.parametrize(
    "operation",
    [
        "INSERT",
        "INSERT OR IGNORE",
        "INSERT OR REPLACE",
        "REPLACE",
    ],
)
def test_duplicate_branch_blocked(db,operation):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            f"{operation} INTO records(code,kind) "
            "VALUES ('ROOT','topic')"
        )

    assert db.execute(
        "SELECT COUNT(*) FROM records"
    ).fetchone()[0] == 1


@pytest.mark.parametrize(
    "code",
    [
        "",
        "root",
        " ROOT",
        "ROOT ",
        "-ROOT",
        "ROOT-",
        "ROOT--01",
        "ROOT_01",
        "ROOT.01",
        "ROOT/01",
        "ROOT%01",
        "ROOT\x00",
        "ROOT\n",
        "ROOT-1-2-3-4-5-6-7-8-9-10",
    ],
)
def test_invalid_code(db,code):
    with pytest.raises(sqlite3.IntegrityError):
        add(db,code)


@pytest.mark.parametrize(
    "kind",
    ["", "TOPIC", "unknown", " document", "topic "],
)
def test_invalid_kind(db,kind):
    with pytest.raises(sqlite3.IntegrityError):
        add(db,"ROOT",kind)


@pytest.mark.parametrize(
    "kind",
    [
        "document","catalog","image",
        "aircraft","component",
    ],
)
def test_same_code_documents_allowed(db,kind):
    first = add(db,"ROOT",kind)
    second = add(db,"ROOT",kind)

    assert first != second


def test_missing_ancestor(db):
    with pytest.raises(sqlite3.IntegrityError):
        add(db,"ROOT-01-02")


def test_missing_document_branch(db):
    with pytest.raises(sqlite3.IntegrityError):
        add(db,"ROOT-01","document")


def test_valid_nested_hierarchy(db):
    add(db,"ROOT-01")
    add(db,"ROOT-01-02")
    add(db,"ROOT-01-02","document")

    assert verify_existing_record_attributes(db)


def test_maximum_depth(db):
    code = "ROOT"

    for i in range(1,10):
        code += "-" + str(i)
        add(db,code)

    add(db,code,"document")

    assert verify_existing_record_attributes(db)


@pytest.mark.parametrize(
    "kind",
    [
        "document","catalog","image",
        "aircraft","component",
    ],
)
def test_same_code_dependency_blocks_delete(db,kind):
    add(db,"ROOT",kind)

    with pytest.raises(sqlite3.IntegrityError):
        db.execute("DELETE FROM records WHERE id=1")


def test_child_blocks_delete(db):
    add(db,"ROOT-01")

    with pytest.raises(sqlite3.IntegrityError):
        db.execute("DELETE FROM records WHERE id=1")


def test_unrelated_prefix_not_dependency(db):
    add(db,"ROOT2")

    db.execute("DELETE FROM records WHERE id=1")

    assert record_identity_state(db,1) == "RETIRED"


def test_leaf_deletion_and_recreation(db):
    db.execute("DELETE FROM records WHERE id=1")

    new_id = add(db,"ROOT")

    assert new_id != 1
    assert record_identity_state(db,1) == "RETIRED"
    assert record_identity_state(db,new_id) == "ACTIVE"


def test_old_identity_cannot_be_reused(db):
    db.execute("DELETE FROM records WHERE id=1")

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "INSERT INTO records(id,code,kind) "
            "VALUES (1,'ROOT','topic')"
        )


def test_explicit_leaf_first_deletion(db):
    child = add(db,"ROOT-01")
    document = add(db,"ROOT-01","document")

    for record_id in (document,child,1):
        db.execute(
            "DELETE FROM records WHERE id=?",
            (record_id,),
        )

    assert db.execute(
        "SELECT COUNT(*) FROM records"
    ).fetchone()[0] == 0


def test_transaction_rollback(db):
    new_id = add(db,"ROOT-01")

    db.rollback()
    db.execute("BEGIN")

    assert record_identity_state(db,new_id) == "UNKNOWN"
    assert record_identity_state(db,1) == "ACTIVE"


def test_integrity(db):
    assert db.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert db.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize(
    "code,kind",
    [
        ("ROOT","topic"),
        ("root","topic"),
        ("ROOT-01-02","topic"),
        ("OTHER","document"),
        ("ROOT","unknown"),
    ],
)
def test_invalid_existing_data_rejected(code,kind):
    c = make_database()

    try:
        add(c,code,kind)

        with pytest.raises(BranchIdentityError):
            install_branch_attribute_protection(c)

        assert c.execute(
            "SELECT COUNT(*) FROM sqlite_master "
            "WHERE type='trigger' "
            "AND name='records_attributes_immutable'"
        ).fetchone()[0] == 0

    finally:
        c.close()
