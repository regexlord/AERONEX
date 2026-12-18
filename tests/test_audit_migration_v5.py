from backend.database.provider import sqlite3

import pytest

from backend.audit.hash_chain_v5 import (
    AUDIT_COLUMNS,
    GENESIS,
    AuditIntegrityError,
    build_chain,
    event_digest,
    read_audit_records,
    verify_chain,
)

from backend.database.record_protection_v5 import (
    install_record_protection,
    verify_record_protection,
)


@pytest.fixture
def v4_connection(isolated_connection):

    c = isolated_connection

    assert not c.in_transaction

    c.execute("PRAGMA foreign_keys=ON")

    assert c.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] == 1

    assert c.execute(
        "PRAGMA user_version"
    ).fetchone()[0] == 4

    return c


def append_event(c, identity):

    c.execute(
        "INSERT INTO audit_logs "
        "(event_id,module,action,result) "
        "VALUES (?, 'system', 'SYNTHETIC', 'success')",
        (identity,)
    )


def snapshot(c):

    return (
        c.execute(
            "SELECT * FROM audit_logs ORDER BY rowid"
        ).fetchall(),
        c.execute(
            "SELECT * FROM s1000d_validation ORDER BY id"
        ).fetchall(),
    )


def test_real_v4_contract(v4_connection):

    c = v4_connection

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


def test_real_schema_protection(v4_connection):

    c = v4_connection

    before = snapshot(c)

    c.execute("BEGIN IMMEDIATE")

    install_record_protection(c)

    assert verify_record_protection(c)

    assert snapshot(c) == before

    c.rollback()


def test_real_schema_append(v4_connection):

    c = v4_connection

    c.execute("BEGIN IMMEDIATE")

    install_record_protection(c)

    append_event(c, "ax-c1-append")

    assert c.execute(
        "SELECT COUNT(*) FROM audit_logs WHERE event_id=?",
        ("ax-c1-append",)
    ).fetchone()[0] == 1

    c.rollback()


def test_real_schema_replace_blocked(v4_connection):

    c = v4_connection

    c.execute("PRAGMA recursive_triggers=OFF")
    c.execute("BEGIN IMMEDIATE")

    append_event(c, "ax-c1-replace")

    install_record_protection(c)

    before = snapshot(c)

    with pytest.raises(sqlite3.IntegrityError):

        c.execute(
            "INSERT OR REPLACE INTO audit_logs "
            "(event_id,module,action,result) "
            "VALUES ('ax-c1-replace','system',"
            "'CHANGED','success')"
        )

    assert snapshot(c) == before

    c.rollback()


def test_real_schema_rollback(v4_connection):

    c = v4_connection

    before = c.execute(
        "SELECT name,sql FROM sqlite_schema "
        "WHERE type='trigger' ORDER BY name"
    ).fetchall()

    c.execute("BEGIN IMMEDIATE")

    install_record_protection(c)

    c.rollback()

    after = c.execute(
        "SELECT name,sql FROM sqlite_schema "
        "WHERE type='trigger' ORDER BY name"
    ).fetchall()

    assert after == before


def test_foreign_key_integrity_preserved(v4_connection):

    c = v4_connection

    c.execute("BEGIN IMMEDIATE")

    install_record_protection(c)

    with pytest.raises(sqlite3.IntegrityError):

        c.execute(
            "INSERT INTO s1000d_validation "
            "(id,revision_id,validation_type,result) "
            "VALUES ('ax-c1-invalid','missing-revision',"
            "'xsd','passed')"
        )

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    c.rollback()


def records():

    result = []

    for index in range(3):

        row = {key: "" for key in AUDIT_COLUMNS}

        row.update(
            event_id=f"event-{index}",
            module="system",
            action="TEST",
            result="success"
        )

        result.append(row)

    return result


def test_empty_chain():

    assert verify_chain([], []) == (0, GENESIS)


def test_chain_roundtrip():

    rows = records()

    entries = list(build_chain(rows))

    assert verify_chain(rows, entries) == (
        3,
        entries[-1][3]
    )


def test_chain_deterministic():

    rows = records()

    assert list(build_chain(rows)) == list(build_chain(rows))


def test_chain_mutation_detected():

    rows = records()
    entries = list(build_chain(rows))

    rows[1]["action"] = "CHANGED"

    with pytest.raises(AuditIntegrityError):
        verify_chain(rows, entries)


def test_chain_deletion_detected():

    rows = records()
    entries = list(build_chain(rows))

    with pytest.raises(AuditIntegrityError):
        verify_chain(rows[:-1], entries)


def test_chain_reordering_detected():

    rows = records()
    entries = list(build_chain(rows))

    with pytest.raises(AuditIntegrityError):
        verify_chain(rows[::-1], entries)


def test_chain_duplicate_detected():

    rows = records()

    rows[1]["event_id"] = rows[0]["event_id"]

    with pytest.raises(AuditIntegrityError):
        list(build_chain(rows))


def test_chain_extra_entry_detected():

    rows = records()
    entries = list(build_chain(rows))

    with pytest.raises(AuditIntegrityError):
        verify_chain(rows, entries + [entries[-1]])


def test_external_head_mismatch():

    rows = records()
    entries = list(build_chain(rows))

    with pytest.raises(AuditIntegrityError):
        verify_chain(rows, entries, expected_head=GENESIS)


def test_invalid_digest_rejected():

    with pytest.raises(AuditIntegrityError):
        event_digest("invalid", 1, records()[0])


def test_invalid_sequence_rejected():

    with pytest.raises(AuditIntegrityError):
        event_digest(GENESIS, 0, records()[0])


def test_real_audit_chain(v4_connection):

    c = v4_connection

    c.execute("BEGIN IMMEDIATE")

    append_event(c, "ax-c1-chain-1")
    append_event(c, "ax-c1-chain-2")

    rows = list(read_audit_records(c))
    entries = list(build_chain(rows))

    assert verify_chain(rows, entries) == (
        len(rows),
        entries[-1][3]
    )

    c.rollback()
