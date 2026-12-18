import pytest

from backend.database.provider import sqlite3

from backend.audit.hash_chain_v5 import (
    AuditIntegrityError,
)

from backend.audit.persistent_chain_v5 import (
    verify_persistent_chain,
)

from backend.database.audit_integration_v5 import (
    audit_write_scope,
    migrate_v4_to_v5,
    schema_version,
    verify_v5,
)


def insert_event(c, identity):

    c.execute(
        "INSERT INTO audit_logs "
        "(event_id,module,action,result) "
        "VALUES (?, 'system', 'C3_TEST', 'success')",
        (identity,)
    )


@pytest.fixture
def v5(isolated_connection):

    c = isolated_connection

    assert not c.in_transaction
    assert schema_version(c) == 4

    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA recursive_triggers=OFF")
    c.execute("BEGIN IMMEDIATE")

    insert_event(c, "c3-history")

    migrate_v4_to_v5(c)

    yield c

    if c.in_transaction:
        c.rollback()


def test_schema_v5(v5):

    assert schema_version(v5) == 5

    count, head = verify_v5(v5)

    assert count >= 1
    assert len(head) == 64


def test_migration_idempotent(v5):

    before = verify_v5(v5)

    assert migrate_v4_to_v5(v5) == before


def test_audit_scope_v5(v5):

    count, head = verify_v5(v5)

    with audit_write_scope(v5, "c3-new"):
        insert_event(v5, "c3-new")

    after_count, after_head = verify_v5(v5)

    assert after_count == count + 1
    assert after_head != head


def test_audit_scope_v4(isolated_connection):

    c = isolated_connection

    c.execute("BEGIN IMMEDIATE")

    with audit_write_scope(c, "c3-v4"):
        insert_event(c, "c3-v4")

    assert schema_version(c) == 4

    assert c.execute(
        "SELECT COUNT(*) FROM audit_logs "
        "WHERE event_id='c3-v4'"
    ).fetchone()[0] == 1

    c.rollback()


def test_audit_scope_rollback(v5):

    before = verify_v5(v5)

    with pytest.raises(ValueError):

        with audit_write_scope(v5, "c3-rollback"):

            insert_event(v5, "c3-rollback")

            raise ValueError("Synthetic failure")

    assert verify_v5(v5) == before

    assert v5.execute(
        "SELECT COUNT(*) FROM audit_logs "
        "WHERE event_id='c3-rollback'"
    ).fetchone()[0] == 0


def test_missing_audit_insert(v5):

    before = verify_v5(v5)

    with pytest.raises(AuditIntegrityError):

        with audit_write_scope(v5, "c3-missing"):
            pass

    assert verify_v5(v5) == before


def test_duplicate_audit_event(v5):

    before = verify_v5(v5)

    with pytest.raises(AuditIntegrityError):

        with audit_write_scope(v5, "c3-history"):
            insert_event(v5, "c3-history")

    assert verify_v5(v5) == before


def test_chain_failure_rolls_back_event(v5):

    from backend.audit.persistent_chain_v5 import TRIGGERS

    before = verify_v5(v5)

    v5.execute(
        "DROP TRIGGER ax_v5_chain_no_update"
    )

    with pytest.raises(AuditIntegrityError):

        with audit_write_scope(v5, "c3-failed"):
            insert_event(v5, "c3-failed")

    v5.execute(
        TRIGGERS["ax_v5_chain_no_update"]
    )

    assert verify_v5(v5) == before


@pytest.mark.parametrize(
    "alias", ["rowid", "_rowid_", "oid"]
)
def test_audit_rowid_replacement(v5, alias):

    before = verify_v5(v5)

    rowid = v5.execute(
        "SELECT rowid FROM audit_logs "
        "WHERE event_id='c3-history'"
    ).fetchone()[0]

    with pytest.raises(sqlite3.IntegrityError):

        v5.execute(
            f"INSERT OR REPLACE INTO audit_logs "
            f"({alias},event_id,module,action,result) "
            "VALUES (?, 'c3-replaced', 'system', "
            "'CHANGED', 'success')",
            (rowid,)
        )

    assert verify_v5(v5) == before


@pytest.mark.parametrize(
    "alias", ["rowid", "_rowid_", "oid"]
)
def test_validation_rowid_replacement(alias):

    from backend.database.record_protection_v5 import (
        install_record_protection,
    )

    c = sqlite3.connect(":memory:")

    try:
        c.execute("PRAGMA recursive_triggers=OFF")

        c.execute(
            "CREATE TABLE audit_logs "
            "(event_id TEXT PRIMARY KEY NOT NULL)"
        )

        c.execute(
            "CREATE TABLE s1000d_validation "
            "(id TEXT PRIMARY KEY NOT NULL)"
        )

        c.execute("BEGIN IMMEDIATE")

        c.execute(
            "INSERT INTO s1000d_validation "
            "(rowid,id) VALUES (100,'original')"
        )

        install_record_protection(c)

        with pytest.raises(sqlite3.IntegrityError):

            c.execute(
                f"INSERT OR REPLACE INTO "
                f"s1000d_validation ({alias},id) "
                "VALUES (100,'replacement')"
            )

        assert c.execute(
            "SELECT id FROM s1000d_validation"
        ).fetchall() == [("original",)]

    finally:
        c.close()


def test_outer_migration_rollback(isolated_connection):

    c = isolated_connection

    c.execute("PRAGMA foreign_keys=ON")
    c.execute("BEGIN IMMEDIATE")

    migrate_v4_to_v5(c)

    assert schema_version(c) == 5

    c.rollback()

    assert schema_version(c) == 4

    assert c.execute(
        "SELECT COUNT(*) FROM sqlite_schema "
        "WHERE name='audit_chain_v5'"
    ).fetchone()[0] == 0


def test_migration_requires_transaction(
    isolated_connection
):

    with pytest.raises(AuditIntegrityError):
        migrate_v4_to_v5(isolated_connection)


def test_missing_foreign_key_enforcement(
    isolated_connection
):

    c = isolated_connection

    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(AuditIntegrityError):
        migrate_v4_to_v5(c)

    assert schema_version(c) == 4

    c.rollback()


def test_direct_unlinked_write_detected(v5):

    insert_event(v5, "c3-unlinked")

    with pytest.raises(AuditIntegrityError):
        verify_persistent_chain(v5)
