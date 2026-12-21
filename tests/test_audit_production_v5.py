import hashlib
import json

from pathlib import Path

import pytest

from backend.database.provider import sqlite3
from backend.database.migrations import migrate

from backend.audit.logger import log_event

from backend.audit.hash_chain_v5 import (
    AuditIntegrityError,
)

from backend.database.audit_integration_v5 import (
    migrate_v4_to_v5,
    schema_version,
    verify_v5,
)


@pytest.fixture
def v5(isolated_connection):

    c = isolated_connection

    assert schema_version(c) == 4

    c.execute("PRAGMA foreign_keys=ON")
    c.execute("BEGIN IMMEDIATE")

    migrate_v4_to_v5(c)

    yield c

    if c.in_transaction:
        c.rollback()


def test_real_logger_v5(v5):

    count, head = verify_v5(v5)

    identity = log_event(
        v5,
        module="system",
        action="C4_LOGGER",
        target_type="test",
        target_id="synthetic",
        new_value={
            "status": "active",
            "password": "not-for-audit",
        }
    )

    after_count, after_head = verify_v5(v5)

    assert after_count == count + 1
    assert after_head != head

    row = v5.execute(
        "SELECT new_value FROM audit_logs "
        "WHERE event_id=?",
        (identity,)
    ).fetchone()

    assert json.loads(row[0]) == {
        "status": "active"
    }

    assert v5.execute(
        "SELECT COUNT(*) FROM audit_chain_v5 "
        "WHERE event_id=?",
        (identity,)
    ).fetchone()[0] == 1


@pytest.mark.parametrize(
    "result",
    ["success", "failed", "denied"]
)
def test_real_logger_results(v5, result):

    identity = log_event(
        v5,
        module="auth",
        action="C4_RESULT",
        result=result
    )

    assert v5.execute(
        "SELECT result FROM audit_logs "
        "WHERE event_id=?",
        (identity,)
    ).fetchone()[0] == result

    verify_v5(v5)


def test_real_logger_atomic_rollback(v5):

    before = verify_v5(v5)

    v5.execute("SAVEPOINT c4_test")

    identity = log_event(
        v5,
        module="documents",
        action="C4_ROLLBACK"
    )

    v5.execute("ROLLBACK TO c4_test")
    v5.execute("RELEASE c4_test")

    assert verify_v5(v5) == before

    assert v5.execute(
        "SELECT COUNT(*) FROM audit_logs "
        "WHERE event_id=?",
        (identity,)
    ).fetchone()[0] == 0


def test_real_logger_missing_trigger(v5):

    from backend.audit.persistent_chain_v5 import TRIGGERS

    before = verify_v5(v5)

    v5.execute(
        "DROP TRIGGER ax_v5_chain_no_update"
    )

    with pytest.raises(AuditIntegrityError):

        log_event(
            v5,
            module="system",
            action="C4_MUST_FAIL"
        )

    v5.execute(
        TRIGGERS["ax_v5_chain_no_update"]
    )

    assert verify_v5(v5) == before


def test_real_logger_v4(isolated_connection):

    c = isolated_connection

    c.execute("BEGIN IMMEDIATE")

    identity = log_event(
        c,
        module="system",
        action="C4_LEGACY"
    )

    assert schema_version(c) == 4

    assert c.execute(
        "SELECT COUNT(*) FROM audit_logs "
        "WHERE event_id=?",
        (identity,)
    ).fetchone()[0] == 1

    c.rollback()


def test_real_migration_engine(
    isolated_connection,
    tmp_path,
    monkeypatch
):

    c = isolated_connection

    assert not c.in_transaction

    c.execute("PRAGMA foreign_keys=ON")

    monkeypatch.setattr(
        Path,
        "home",
        classmethod(lambda cls: tmp_path)
    )

    migrate(c, target_version=5)

    assert schema_version(c) == 5
    assert not c.in_transaction

    c.execute("BEGIN")

    before = verify_v5(c)

    c.rollback()

    migrate(c, target_version=5)

    c.execute("BEGIN")

    assert verify_v5(c) == before

    c.rollback()

    backups = list(
        (tmp_path / "Aeronex_Private_Backups")
        .glob("migration_*.db")
    )

    assert len(backups) == 1

    backup = backups[0]

    manifest = json.loads(
        backup.with_suffix(".json")
        .read_text(encoding="utf-8")
    )

    assert manifest["schema_version"] == 4

    assert manifest["sha256"] == hashlib.sha256(
        backup.read_bytes()
    ).hexdigest()

    assert manifest["integrity_check"] == "ok"

    recovery = sqlite3.connect(str(backup))

    try:
        assert schema_version(recovery) == 4

        assert recovery.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

    finally:
        recovery.close()


def test_invalid_migration_target(
    isolated_connection
):

    with pytest.raises(RuntimeError):

        migrate(
            isolated_connection,
            target_version=6
        )


def test_default_migration_stays_v4(
    isolated_connection
):

    migrate(isolated_connection)

    assert schema_version(
        isolated_connection
    ) == 4


def test_permission_writer_v5(
    v5,
    monkeypatch
):

    from backend.audit import permission_audit as writer
    from backend.permissions.model import PermissionOrigin

    actor_id = "c4-synthetic-admin"
    permission_id = "c4-synthetic-permission"

    snapshot = {
        "permission_id": permission_id,
        "origin": PermissionOrigin.INDIVIDUAL.value,
        "subject_id": "c4-synthetic-subject",
        "scope": "record",
        "target": "123",
        "effect": "ALLOW",
        "granted_by": actor_id,
        "created_at": "2026-12-10T00:00:00Z",
        "expires_at": None,
        "revoked_by": None,
        "revoked_at": None,
    }

    # Synthetic authorization context for writer-only testing.
    # Real authorization remains covered by existing tests.
    monkeypatch.setattr(
        writer,
        "require_write_context",
        lambda connection: None
    )

    monkeypatch.setattr(
        writer,
        "require_context",
        lambda connection: None
    )

    monkeypatch.setattr(
        writer,
        "canonical_actor",
        lambda connection, identity: (
            actor_id, "synthetic-admin", "01"
        )
    )

    monkeypatch.setattr(
        writer,
        "permission_snapshot",
        lambda connection, origin, identity: snapshot
    )

    count, head = verify_v5(v5)

    identity = writer.write_permission_audit(
        v5,
        actor_id,
        origin=PermissionOrigin.INDIVIDUAL,
        permission_id=permission_id,
        action="PERMISSION_GRANTED"
    )

    assert verify_v5(v5)[0] == count + 1

    row = v5.execute(
        "SELECT user_id,new_value FROM audit_logs "
        "WHERE event_id=?",
        (identity,)
    ).fetchone()

    assert row[0] == actor_id
    assert json.loads(row[1]) == snapshot

    with pytest.raises(writer.PermissionAuditError):

        writer.write_permission_audit(
            v5,
            actor_id,
            origin=PermissionOrigin.INDIVIDUAL,
            permission_id=permission_id,
            action="PERMISSION_GRANTED"
        )

    assert verify_v5(v5)[0] == count + 1

    snapshot["revoked_by"] = actor_id
    snapshot["revoked_at"] = "2026-12-10T01:00:00Z"

    writer.write_permission_audit(
        v5,
        actor_id,
        origin=PermissionOrigin.INDIVIDUAL,
        permission_id=permission_id,
        action="PERMISSION_REVOKED"
    )

    assert verify_v5(v5)[0] == count + 2
