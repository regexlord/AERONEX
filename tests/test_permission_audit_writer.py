"""Dedicated permission audit writer security tests."""

import json

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from backend.database.atomic_migration_v5 import (
    prepare_atomic_v5_candidate,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

from backend.permissions.department_repository import (
    insert_department,
)

from backend.permissions.identity_renewal import (
    grant_permission_by_identity,
)

from backend.permissions.permission_lifecycle import (
    revoke_permission,
)

from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)

from backend.audit.permission_audit import (
    PermissionAuditError,
    write_permission_audit,
)

from test_migration_v5_schema import v4


@pytest.fixture
def environment():

    fixture = v4.__wrapped__(
        SimpleNamespace(param=1)
    )

    c = next(fixture)

    try:

        prepare_atomic_v5_candidate(
            c,
            expected_source_schema_sha256=(
                schema_fingerprint(c)
            ),
        )

        admin = c.execute(
            "SELECT user_id FROM users "
            "WHERE role='01' LIMIT 1"
        ).fetchone()[0]

        limited = c.execute(
            "SELECT user_id FROM users "
            "WHERE role='03' LIMIT 1"
        ).fetchone()[0]

        department = insert_department(
            c,
            admin,
            "Audit Test Department",
        )

        yield (
            c,
            admin,
            limited,
            department.department_id,
        )

    finally:
        fixture.close()


def create_permission(
    environment,
    origin,
    effect,
):

    c, admin, limited, department = environment

    subject = (
        limited
        if origin is PermissionOrigin.INDIVIDUAL
        else department
    )

    rule = PermissionRule(
        scope=PermissionScope.CATEGORY,
        target="document",
        effect=effect,
        origin=origin,
    )

    result = grant_permission_by_identity(
        c,
        admin,
        subject,
        rule,
        reason="SECRET_REASON_SENTINEL",
        description="SECRET_DESCRIPTION_SENTINEL",
    )

    return (
        result.permission_id
        if origin is PermissionOrigin.INDIVIDUAL
        else result
    )


@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
@pytest.mark.parametrize(
    "effect",
    list(PermissionEffect),
)
@pytest.mark.parametrize(
    "action",
    ["PERMISSION_GRANTED", "PERMISSION_REVOKED"],
)
def test_audit_identity_and_snapshot(
    environment,
    origin,
    effect,
    action,
):

    c, admin, limited, department = environment

    permission_id = create_permission(
        environment, origin, effect
    )

    if action == "PERMISSION_REVOKED":

        revoke_permission(
            c,
            admin,
            origin,
            permission_id,
            reason="SECRET_REVOCATION_SENTINEL",
        )

    event_id = write_permission_audit(
        c,
        admin,
        origin=origin,
        permission_id=permission_id,
        action=action,
    )

    row = c.execute(
        "SELECT user_id,role,module,action,"
        "target_type,target_id,old_value,"
        "new_value,result,details,timestamp "
        "FROM audit_logs WHERE event_id=?",
        (event_id,),
    ).fetchone()

    assert row is not None

    assert tuple(row[:6]) == (
        admin,
        "01",
        "permissions",
        action,
        origin.value + "_permission",
        str(permission_id),
    )

    snapshot = json.loads(row[7])

    assert snapshot["permission_id"] == permission_id
    assert snapshot["effect"] == effect.value
    assert snapshot["origin"] == origin.value
    assert snapshot["granted_by"] == admin
    assert snapshot["scope"] == "category"
    assert snapshot["target"] == "document"

    assert snapshot["subject_id"] == (
        limited
        if origin is PermissionOrigin.INDIVIDUAL
        else department
    )

    assert row[8] == "success"

    assert "SECRET_" not in str(tuple(row))

    timestamp = datetime.fromisoformat(
        row[10].replace("Z", "+00:00")
    )

    assert timestamp.utcoffset().total_seconds() == 0

    if action == "PERMISSION_REVOKED":

        previous = json.loads(row[6])

        assert previous["revoked_by"] is None
        assert previous["revoked_at"] is None
        assert snapshot["revoked_by"] == admin
        assert snapshot["revoked_at"] is not None

    else:

        assert row[6] is None
        assert snapshot["revoked_by"] is None


@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
@pytest.mark.parametrize(
    "effect",
    list(PermissionEffect),
)
def test_duplicate_audit_rejected(
    environment,
    origin,
    effect,
):

    c, admin, _, _ = environment

    permission_id = create_permission(
        environment, origin, effect
    )

    args = dict(
        origin=origin,
        permission_id=permission_id,
        action="PERMISSION_GRANTED",
    )

    write_permission_audit(c, admin, **args)

    count = c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0]

    with pytest.raises(PermissionAuditError):
        write_permission_audit(c, admin, **args)

    assert c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0] == count


@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
def test_unrevoked_permission_rejected(
    environment,
    origin,
):

    c, admin, _, _ = environment

    permission_id = create_permission(
        environment,
        origin,
        PermissionEffect.ALLOW,
    )

    with pytest.raises(PermissionAuditError):

        write_permission_audit(
            c,
            admin,
            origin=origin,
            permission_id=permission_id,
            action="PERMISSION_REVOKED",
        )


@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
def test_non_admin_rejected(
    environment,
    origin,
):

    c, admin, limited, _ = environment

    permission_id = create_permission(
        environment,
        origin,
        PermissionEffect.ALLOW,
    )

    before = c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0]

    with pytest.raises(Exception):

        write_permission_audit(
            c,
            limited,
            origin=origin,
            permission_id=permission_id,
            action="PERMISSION_GRANTED",
        )

    assert c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0] == before


@pytest.mark.parametrize(
    "action",
    [
        "",
        "GRANT",
        "DELETE",
        "PERMISSION_GRANTED ",
        None,
        1,
        True,
    ],
)
def test_invalid_action(
    environment,
    action,
):

    c, admin, _, _ = environment

    with pytest.raises(PermissionAuditError):

        write_permission_audit(
            c,
            admin,
            origin=PermissionOrigin.INDIVIDUAL,
            permission_id=1,
            action=action,
        )


@pytest.mark.parametrize(
    "origin",
    ["individual", "department", None, 1, True],
)
def test_invalid_origin(
    environment,
    origin,
):

    c, admin, _, _ = environment

    with pytest.raises(PermissionAuditError):

        write_permission_audit(
            c,
            admin,
            origin=origin,
            permission_id=1,
            action="PERMISSION_GRANTED",
        )


@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
def test_audit_insert_failure(
    environment,
    origin,
):

    c, admin, _, _ = environment

    permission_id = create_permission(
        environment,
        origin,
        PermissionEffect.ALLOW,
    )

    before = c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0]

    c.execute(
        """
        CREATE TRIGGER test_audit_insert_failure
        BEFORE INSERT ON audit_logs
        BEGIN
            SELECT RAISE(ABORT, 'Injected failure');
        END
        """
    )

    with pytest.raises(Exception):

        write_permission_audit(
            c,
            admin,
            origin=origin,
            permission_id=permission_id,
            action="PERMISSION_GRANTED",
        )

    assert c.in_transaction

    assert c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0] == before


@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
def test_outer_transaction_rollback(
    environment,
    origin,
):

    c, admin, _, _ = environment

    before = c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0]

    c.execute("SAVEPOINT outer_permission")

    permission_id = create_permission(
        environment,
        origin,
        PermissionEffect.ALLOW,
    )

    event_id = write_permission_audit(
        c,
        admin,
        origin=origin,
        permission_id=permission_id,
        action="PERMISSION_GRANTED",
    )

    c.execute("ROLLBACK TO outer_permission")
    c.execute("RELEASE outer_permission")

    assert c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0] == before

    assert c.execute(
        "SELECT 1 FROM audit_logs WHERE event_id=?",
        (event_id,),
    ).fetchone() is None

    table = (
        "individual_permissions_v2"
        if origin is PermissionOrigin.INDIVIDUAL
        else "department_permissions"
    )

    assert c.execute(
        f"SELECT 1 FROM {table} WHERE id=?",
        (permission_id,),
    ).fetchone() is None


def test_missing_transaction(environment):

    c, admin, _, _ = environment

    c.rollback()

    with pytest.raises(Exception):

        write_permission_audit(
            c,
            admin,
            origin=PermissionOrigin.INDIVIDUAL,
            permission_id=1,
            action="PERMISSION_GRANTED",
        )
