from datetime import datetime, timezone, timedelta
from uuid import uuid4

import pytest

from test_migration_v5_schema import v4

from backend.database.atomic_migration_v5 import (
    prepare_atomic_v5_candidate,
)
from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)
from backend.permissions.database_authorization_v4 import (
    authorize_record_v4,
)
from backend.permissions.database_authorization_v7 import (
    authorize_record_v7,
)
from backend.permissions.identity_rule_loader_v4 import (
    load_effective_permission_rules_v4,
)
from backend.permissions.identity_rule_loader_v7 import (
    load_effective_permission_rules_v7,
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

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)
CREATED = NOW - timedelta(days=2)
EXPIRED = NOW - timedelta(days=1)
FUTURE = NOW + timedelta(days=1)


def stamp(value):
    return value.isoformat(timespec="microseconds")


@pytest.fixture
def candidate(v4):
    c = v4

    c.execute("DELETE FROM user_permissions")

    admin = c.execute(
        "SELECT user_id FROM users WHERE role='01'"
    ).fetchone()[0]

    limited = c.execute(
        "SELECT user_id FROM users WHERE role='03'"
    ).fetchone()[0]

    c.execute(
        "INSERT INTO users(name,role,digest) "
        "VALUES('viewer','02','synthetic')"
    )

    viewer = c.execute(
        "SELECT user_id FROM users WHERE role='02'"
    ).fetchone()[0]

    c.executemany(
        "INSERT INTO records(id,code,title,kind) "
        "VALUES(?,?,?,?)",
        (
            (3, "ROOT-01", "Branch A", "topic"),
            (4, "ROOT-01", "Document A", "document"),
            (5, "ROOT-02", "Branch B", "topic"),
            (6, "ROOT-02", "Document B", "document"),
            (7, "ROOT-01-01", "Nested", "topic"),
            (8, "ROOT-01-01", "Image", "image"),
            (9, "ROOT-010", "Sibling", "topic"),
            (10, "ROOT-010", "Sibling doc", "document"),
        ),
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    prepare_atomic_v5_candidate(
        c,
        expected_source_schema_sha256=schema_fingerprint(c),
        now=NOW,
    )

    department = str(uuid4())

    c.execute(
        "INSERT INTO departments("
        "department_id,name,name_key,description,"
        "is_active,created_by,created_at,updated_at"
        ") VALUES(?,?,?,?,?,?,?,?)",
        (
            department,
            "Engineering",
            "engineering",
            "",
            1,
            admin,
            stamp(CREATED),
            stamp(CREATED),
        ),
    )

    c.execute(
        "UPDATE users SET department_id=? WHERE user_id=?",
        (department, limited),
    )

    return c, admin, limited, viewer, department


def grant(
    candidate,
    origin,
    scope,
    target,
    effect,
    expires_at=None,
):
    c, admin, limited, viewer, department = candidate

    subject = (
        limited
        if origin is PermissionOrigin.INDIVIDUAL
        else department
    )

    result = grant_permission_by_identity(
        c,
        admin,
        subject,
        PermissionRule(scope, target, effect, origin),
        reason="Differential security test",
        description="Synthetic permission",
        expires_at=expires_at,
        now=CREATED,
    )

    return (
        result.permission_id
        if origin is PermissionOrigin.INDIVIDUAL
        else result
    )


def compare(c, user, record_id, expected, now=NOW):
    assert authorize_record_v4(
        c, user, record_id, now=now
    ) is expected

    assert authorize_record_v7(
        c, user, record_id, now=now
    ) is expected


@pytest.mark.parametrize(
    "individual",
    [None, PermissionEffect.ALLOW, PermissionEffect.DENY],
)
@pytest.mark.parametrize(
    "department_effect",
    [None, PermissionEffect.ALLOW, PermissionEffect.DENY],
)
@pytest.mark.parametrize(
    "individual_scope,individual_target",
    [
        (PermissionScope.CATEGORY, "document"),
        (PermissionScope.BRANCH, "ROOT-01"),
        (PermissionScope.RECORD, "4"),
    ],
)
@pytest.mark.parametrize(
    "department_scope,department_target",
    [
        (PermissionScope.CATEGORY, "document"),
        (PermissionScope.BRANCH, "ROOT-01"),
        (PermissionScope.RECORD, "4"),
    ],
)
def test_differential_policy(
    candidate,
    individual,
    department_effect,
    individual_scope,
    individual_target,
    department_scope,
    department_target,
):
    c, admin, limited, viewer, department = candidate

    rules = []

    if individual is not None:
        grant(
            candidate,
            PermissionOrigin.INDIVIDUAL,
            individual_scope,
            individual_target,
            individual,
        )

        rules.append((
            individual_scope,
            individual_target,
            individual,
        ))

    if department_effect is not None:
        grant(
            candidate,
            PermissionOrigin.DEPARTMENT,
            department_scope,
            department_target,
            department_effect,
        )

        rules.append((
            department_scope,
            department_target,
            department_effect,
        ))

    old = load_effective_permission_rules_v4(
        c, limited, now=NOW
    )

    new = load_effective_permission_rules_v7(
        c, limited, now=NOW
    )

    assert old == new

    for record_id, kind, code in c.execute(
        "SELECT id,kind,code FROM records ORDER BY id"
    ).fetchall():

        effects = []

        for scope, target, effect in rules:

            if scope is PermissionScope.CATEGORY:
                matches = kind == target

            elif scope is PermissionScope.RECORD:
                matches = str(record_id) == target

            else:
                matches = (
                    code == target
                    or code.startswith(target + "-")
                )

            if matches:
                effects.append(effect)

        expected = (
            PermissionEffect.ALLOW in effects
            and PermissionEffect.DENY not in effects
        )

        compare(c, limited, record_id, expected)
        compare(c, admin, record_id, True)
        compare(c, viewer, record_id, True)


@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
def test_lifecycle_freshness(candidate, origin):
    c, admin, limited, viewer, department = candidate

    permission_id = grant(
        candidate,
        origin,
        PermissionScope.RECORD,
        "4",
        PermissionEffect.ALLOW,
        FUTURE,
    )

    compare(c, limited, 4, True)
    compare(c, limited, 4, False, FUTURE)

    compare(
        c, limited, 4, True,
        FUTURE - timedelta(microseconds=1)
    )

    compare(
        c, limited, 4, False,
        CREATED - timedelta(microseconds=1)
    )

    c.execute("SAVEPOINT revoke_test")

    revoke_permission(
        c,
        admin,
        origin,
        permission_id,
        reason="Test revocation",
        now=NOW,
    )

    compare(c, limited, 4, False)

    c.execute("ROLLBACK TO revoke_test")
    c.execute("RELEASE revoke_test")

    compare(c, limited, 4, True)


def test_department_status(candidate):
    c, admin, limited, viewer, department = candidate

    grant(
        candidate,
        PermissionOrigin.DEPARTMENT,
        PermissionScope.BRANCH,
        "ROOT-01",
        PermissionEffect.ALLOW,
    )

    compare(c, limited, 4, True)

    c.execute("SAVEPOINT department_test")

    c.execute(
        "UPDATE departments SET is_active=0 "
        "WHERE department_id=?",
        (department,),
    )

    compare(c, limited, 4, False)

    c.execute("ROLLBACK TO department_test")
    c.execute("RELEASE department_test")

    compare(c, limited, 4, True)


def test_disabled_user(candidate):
    c, admin, limited, viewer, department = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        PermissionScope.RECORD,
        "4",
        PermissionEffect.ALLOW,
    )

    compare(c, limited, 4, True)

    c.execute(
        "UPDATE users SET digest='!disabled' "
        "WHERE user_id=?",
        (limited,),
    )

    compare(c, limited, 4, False)


@pytest.mark.parametrize(
    "record_id",
    [None, True, False, 0, -1, "4", 4.0, 999999],
)
def test_invalid_record_identity(candidate, record_id):
    c, admin, limited, viewer, department = candidate

    compare(c, admin, record_id, False)
    compare(c, limited, record_id, False)


@pytest.mark.parametrize(
    "identity",
    [
        None,
        "",
        "invalid",
        123,
        "00000000-0000-0000-0000-000000000000",
        "12345678-1234-4234-8234-123456789abc",
    ],
)
def test_invalid_user_identity(candidate, identity):
    c = candidate[0]
    compare(c, identity, 4, False)


def test_expired_permission(candidate):
    c, admin, limited, viewer, department = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        PermissionScope.RECORD,
        "4",
        PermissionEffect.ALLOW,
        EXPIRED,
    )

    compare(c, limited, 4, False)


def test_expired_deny(candidate):
    c, admin, limited, viewer, department = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        PermissionScope.RECORD,
        "4",
        PermissionEffect.ALLOW,
    )

    grant(
        candidate,
        PermissionOrigin.DEPARTMENT,
        PermissionScope.RECORD,
        "4",
        PermissionEffect.DENY,
        EXPIRED,
    )

    compare(c, limited, 4, True)


def test_temporary_schema_rejected(candidate):
    c, admin, limited, viewer, department = candidate

    c.execute("CREATE TEMP TABLE records(id INTEGER)")

    compare(c, admin, 4, False)
    compare(c, limited, 4, False)


def test_missing_identity_trigger(candidate):
    c, admin, limited, viewer, department = candidate

    c.execute(
        "DROP TRIGGER records_identity_insert_guard"
    )

    compare(c, admin, 4, False)
    compare(c, limited, 4, False)


def test_corrupt_historical_metadata(candidate):
    c, admin, limited, viewer, department = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        PermissionScope.RECORD,
        "4",
        PermissionEffect.ALLOW,
    )

    permission_id = grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        PermissionScope.RECORD,
        "6",
        PermissionEffect.DENY,
        EXPIRED,
    )

    compare(c, limited, 4, True)

    triggers = c.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type='trigger' "
        "AND tbl_name='individual_permissions_v2'"
    ).fetchall()

    for (name,) in triggers:
        if name.endswith("_branch_bind"):
            continue
        if name.endswith("_branch_target_guard"):
            continue
        quoted = name.replace('"', '""')
        c.execute('DROP TRIGGER "' + quoted + '"')

    c.execute(
        "UPDATE individual_permissions_v2 "
        "SET description=? WHERE id=?",
        ("Invalid\u200bdescription", permission_id),
    )

    compare(c, limited, 4, False)
