import pytest

from backend.database.provider import sqlite3

from backend.permissions.model import PermissionOrigin

from backend.permissions.branch_binding import (
    binding_table,
    load_branch_binding,
)

from backend.permissions.permission_lifecycle import (
    revoke_permission,
)

from backend.permissions.reference_integrity import (
    verify_permission_references,
    ReferenceIntegrityError,
)

from test_permission_target_constraints_v2 import (
    db,
    grant,
    TABLES,
)

pytestmark = pytest.mark.security


def get_origin(definition):
    return (
        PermissionOrigin.INDIVIDUAL
        if definition[1] == "user_id"
        else PermissionOrigin.DEPARTMENT
    )


def add_branch(c):
    return c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-A','topic')"
    ).lastrowid


def temporarily_remove_trigger(
    c, trigger, statement, parameters=()
):
    row = c.execute(
        "SELECT sql FROM sqlite_master "
        "WHERE type='trigger' AND name=?",
        (trigger,),
    ).fetchone()

    assert row is not None
    assert row[0]

    c.execute(f"DROP TRIGGER {trigger}")

    try:
        c.execute(statement, parameters)
    finally:
        c.execute(row[0])


def test_empty_permission_schema(db):
    assert verify_permission_references(db[0]) is True


@pytest.mark.parametrize("definition", TABLES)
@pytest.mark.parametrize("effect", ("ALLOW", "DENY"))
@pytest.mark.parametrize("scope,target", (
    ("category", "document"),
    ("record", "2"),
    ("branch", "ROOT"),
))
def test_valid_permission_references(
    db, definition, effect, scope, target
):
    grant(db, definition, scope, target, effect)

    assert verify_permission_references(db[0]) is True


@pytest.mark.parametrize("definition", TABLES)
@pytest.mark.parametrize("effect", ("ALLOW", "DENY"))
def test_retired_record_reference(
    db, definition, effect
):
    c = db[0]

    grant(db, definition, "record", "2", effect)

    c.execute("DELETE FROM records WHERE id=2")

    assert verify_permission_references(c) is True


@pytest.mark.parametrize("definition", TABLES)
@pytest.mark.parametrize("effect", ("ALLOW", "DENY"))
def test_retired_branch_reference(
    db, definition, effect
):
    c = db[0]
    origin = get_origin(definition)

    old_id = add_branch(c)

    permission_id = grant(
        db, definition, "branch", "ROOT-A", effect
    )

    c.execute(
        "DELETE FROM records WHERE id=?",
        (old_id,),
    )

    assert verify_permission_references(c) is True

    identity = load_branch_binding(
        c, origin, permission_id
    )

    assert identity.record_id == old_id


@pytest.mark.parametrize("definition", TABLES)
@pytest.mark.parametrize("effect", ("ALLOW", "DENY"))
def test_recreated_branch_preserves_old_identity(
    db, definition, effect
):
    c = db[0]
    origin = get_origin(definition)

    old_id = add_branch(c)

    old_permission = grant(
        db, definition, "branch", "ROOT-A", effect
    )

    c.execute(
        "DELETE FROM records WHERE id=?",
        (old_id,),
    )

    new_id = add_branch(c)

    assert new_id != old_id

    new_permission = grant(
        db, definition, "branch", "ROOT-A", effect
    )

    old_binding = load_branch_binding(
        c, origin, old_permission
    )

    new_binding = load_branch_binding(
        c, origin, new_permission
    )

    assert old_binding.record_id == old_id
    assert new_binding.record_id == new_id

    assert verify_permission_references(c) is True


@pytest.mark.parametrize("definition", TABLES)
@pytest.mark.parametrize("effect", ("ALLOW", "DENY"))
def test_missing_branch_binding_detected(
    db, definition, effect
):
    c = db[0]
    origin = get_origin(definition)
    bindings = binding_table(origin)

    permission_id = grant(
        db, definition, "branch", "ROOT", effect
    )

    temporarily_remove_trigger(
        c,
        f"{bindings}_no_delete",
        f"DELETE FROM {bindings} WHERE permission_id=?",
        (permission_id,),
    )

    with pytest.raises(ReferenceIntegrityError):
        verify_permission_references(c)


@pytest.mark.parametrize("definition", TABLES)
@pytest.mark.parametrize("effect", ("ALLOW", "DENY"))
def test_wrong_live_branch_binding_detected(
    db, definition, effect
):
    c = db[0]
    origin = get_origin(definition)
    bindings = binding_table(origin)

    add_branch(c)

    permission_id = grant(
        db, definition, "branch", "ROOT-A", effect
    )

    temporarily_remove_trigger(
        c,
        f"{bindings}_no_update",
        f"UPDATE {bindings} "
        "SET record_id=1 WHERE permission_id=?",
        (permission_id,),
    )

    with pytest.raises(ReferenceIntegrityError):
        verify_permission_references(c)


@pytest.mark.parametrize("definition", TABLES)
@pytest.mark.parametrize("scope,target", (
    ("record", "1"),
    ("category", "topic"),
))
def test_unexpected_branch_binding_detected(
    db, definition, scope, target
):
    c = db[0]
    origin = get_origin(definition)
    bindings = binding_table(origin)

    permission_id = grant(
        db, definition, scope, target
    )

    temporarily_remove_trigger(
        c,
        f"{bindings}_insert_guard",
        f"INSERT INTO {bindings}"
        "(permission_id,record_id) VALUES (?,1)",
        (permission_id,),
    )

    with pytest.raises(ReferenceIntegrityError):
        verify_permission_references(c)


@pytest.mark.parametrize("definition", TABLES)
def test_unknown_record_reference_detected(
    db, definition
):
    c = db[0]
    table = definition[0]

    c.execute(
        f"DROP TRIGGER {table}_target_integrity"
    )

    grant(db, definition, "record", "999999")

    with pytest.raises(ReferenceIntegrityError):
        verify_permission_references(c)


@pytest.mark.parametrize("definition", TABLES)
def test_invalid_revocation_reference_blocked(
    db, definition
):
    c, admin, _, _ = db
    origin = get_origin(definition)

    from backend.permissions.permission_lifecycle import (
        table_names,
    )

    _, revocations = table_names(origin)

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(f'''
            INSERT INTO {revocations}(
                permission_id,
                revoked_by,
                revoked_at,
                reason
            ) VALUES (999999,?,?,?)
        ''', (
            admin,
            "2026-12-03T00:00:00.000000+00:00",
            "Reference test",
        ))

    assert verify_permission_references(c) is True


@pytest.mark.parametrize("definition", TABLES)
def test_valid_revocation_history(db, definition):
    from datetime import datetime, timezone

    c, admin, _, _ = db
    origin = get_origin(definition)

    permission_id = grant(
        db, definition, "record", "2"
    )

    revoke_permission(
        c,
        admin,
        origin,
        permission_id,
        reason="Reference verification",
        now=datetime(
            2026, 12, 3, tzinfo=timezone.utc
        ),
    )

    assert verify_permission_references(c) is True


@pytest.mark.parametrize("definition", TABLES)
def test_missing_binding_table_detected(
    db, definition
):
    c = db[0]
    origin = get_origin(definition)
    bindings = binding_table(origin)

    c.execute(f"DROP TABLE {bindings}")

    with pytest.raises(ReferenceIntegrityError):
        verify_permission_references(c)


def test_transaction_required(db):
    c = db[0]
    c.commit()

    with pytest.raises(Exception):
        verify_permission_references(c)


def test_foreign_keys_required(db):
    c = db[0]

    c.commit()
    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(Exception):
        verify_permission_references(c)


def test_verification_does_not_modify_rows(db):
    c = db[0]

    for definition in TABLES:
        grant(db, definition, "branch", "ROOT")

    before = c.total_changes

    assert verify_permission_references(c) is True
    assert c.total_changes == before


def test_integrity(db):
    c = db[0]

    assert verify_permission_references(c) is True

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
