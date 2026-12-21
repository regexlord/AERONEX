import pytest

from backend.database.provider import sqlite3

from backend.audit.hash_chain_v5 import (
    AuditIntegrityError,
    GENESIS,
)

from backend.audit.persistent_chain_v5 import (
    install_persistent_chain,
    append_persistent_event,
    verify_persistent_chain,
    verify_chain_schema,
)

from backend.database.record_protection_v5 import (
    install_record_protection,
    verify_record_protection,
)


def add_event(c, identity):
    c.execute(
        "INSERT INTO audit_logs "
        "(event_id,module,action,result) "
        "VALUES (?, 'system', 'C2_TEST', 'success')",
        (identity,)
    )


@pytest.fixture
def protected(isolated_connection):
    c = isolated_connection

    assert not c.in_transaction
    assert c.execute(
        "PRAGMA user_version"
    ).fetchone()[0] == 4

    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA recursive_triggers=OFF")
    c.execute("BEGIN IMMEDIATE")

    add_event(c, "c2-history-1")
    add_event(c, "c2-history-2")

    install_record_protection(c)
    install_persistent_chain(c)

    yield c

    if c.in_transaction:
        c.rollback()


def test_historical_records_preserved(protected):
    c = protected

    count, head = verify_persistent_chain(c)

    assert count >= 2
    assert head != GENESIS
    assert verify_record_protection(c)


def test_idempotent_installation(protected):
    c = protected

    before = verify_persistent_chain(c)

    assert install_persistent_chain(c) == before
    assert verify_persistent_chain(c) == before


def test_append_event(protected):
    c = protected

    count, head = verify_persistent_chain(c)

    add_event(c, "c2-new-event")

    sequence, digest = append_persistent_event(
        c, "c2-new-event"
    )

    assert sequence == count + 1
    assert digest != head

    assert verify_persistent_chain(c) == (
        sequence, digest
    )


def test_atomic_rollback(protected):
    c = protected

    before = verify_persistent_chain(c)

    c.execute("SAVEPOINT c2_atomic")

    add_event(c, "c2-rollback")
    append_persistent_event(c, "c2-rollback")

    c.execute("ROLLBACK TO c2_atomic")
    c.execute("RELEASE c2_atomic")

    assert verify_persistent_chain(c) == before

    assert c.execute(
        "SELECT COUNT(*) FROM audit_logs WHERE event_id=?",
        ("c2-rollback",)
    ).fetchone()[0] == 0


def test_unchained_event_detected(protected):
    add_event(protected, "c2-unchained")

    with pytest.raises(AuditIntegrityError):
        verify_persistent_chain(protected)


def test_missing_event_rejected(protected):
    with pytest.raises(AuditIntegrityError):
        append_persistent_event(
            protected, "c2-does-not-exist"
        )


def test_duplicate_event_rejected(protected):
    with pytest.raises(sqlite3.IntegrityError):
        append_persistent_event(
            protected, "c2-history-1"
        )


@pytest.mark.parametrize("sql", [
    "UPDATE audit_chain_v5 SET digest='invalid'",
    "DELETE FROM audit_chain_v5",
    "INSERT OR REPLACE INTO audit_chain_v5 "
    "SELECT * FROM audit_chain_v5 LIMIT 1",
    "INSERT OR REPLACE INTO audit_chain_v5 "
    "SELECT sequence,event_id,previous_digest,digest "
    "FROM audit_chain_v5 ORDER BY sequence DESC LIMIT 1",
])
def test_chain_mutations_blocked(protected, sql):
    before = verify_persistent_chain(protected)

    with pytest.raises(sqlite3.IntegrityError):
        protected.execute(sql)

    assert verify_persistent_chain(protected) == before


def test_external_head_mismatch(protected):
    with pytest.raises(AuditIntegrityError):
        verify_persistent_chain(
            protected, expected_head=GENESIS
        )


def test_trigger_tampering_detected(protected):
    protected.execute(
        "DROP TRIGGER ax_v5_chain_no_update"
    )

    with pytest.raises(AuditIntegrityError):
        verify_chain_schema(protected)


def test_modified_digest_detected(protected):
    protected.execute(
        "DROP TRIGGER ax_v5_chain_no_update"
    )

    protected.execute(
        "UPDATE audit_chain_v5 SET digest=? "
        "WHERE sequence=1",
        ("f" * 64,)
    )

    from backend.audit.persistent_chain_v5 import TRIGGERS

    protected.execute(
        TRIGGERS["ax_v5_chain_no_update"]
    )

    with pytest.raises(AuditIntegrityError):
        verify_persistent_chain(protected)


def test_foreign_keys_preserved(protected):
    assert protected.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


def test_installation_rollback(isolated_connection):
    c = isolated_connection

    c.execute("BEGIN IMMEDIATE")

    install_record_protection(c)
    install_persistent_chain(c)

    c.rollback()

    assert c.execute(
        "SELECT COUNT(*) FROM sqlite_schema "
        "WHERE name='audit_chain_v5'"
    ).fetchone()[0] == 0

    assert c.execute(
        "PRAGMA user_version"
    ).fetchone()[0] == 4


def test_transaction_required(isolated_connection):
    with pytest.raises(AuditIntegrityError):
        install_persistent_chain(isolated_connection)


def test_stable_sequence(protected):
    c = protected

    before = verify_persistent_chain(c)

    assert before == verify_persistent_chain(c)

    entries = c.execute(
        "SELECT sequence FROM audit_chain_v5 "
        "ORDER BY sequence"
    ).fetchall()

    assert [row[0] for row in entries] == list(
        range(1, before[0] + 1)
    )
