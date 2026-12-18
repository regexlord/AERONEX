from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.database.provider import sqlite3

from backend.permissions.model import (
    PermissionRule,
    PermissionScope as Scope,
    PermissionEffect as Effect,
    PermissionOrigin as Origin,
)
from backend.permissions.department_repository import (
    install_department_schema,
    insert_department,
    change_department_status,
    DepartmentAuthorizationError,
    DepartmentPersistenceError,
)
from backend.permissions.department_permission_repository import (
    install_department_permission_schema,
    grant_department_permission,
    list_department_permissions,
    DepartmentPermissionError,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
VIEWER = "22345678-1234-4234-8234-123456789abc"
LIMITED = "32345678-1234-4234-8234-123456789abc"
DISABLED = "42345678-1234-4234-8234-123456789abc"
MISSING = "52345678-1234-4234-8234-123456789abc"

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=1)

TARGETS = {
    Scope.CATEGORY: "document",
    Scope.BRANCH: "ROOT-01",
    Scope.RECORD: "42",
}


def rule(
    scope=Scope.RECORD,
    effect=Effect.ALLOW,
    origin=Origin.DEPARTMENT,
):
    return PermissionRule(
        scope, TARGETS[scope], effect, origin
    )


@pytest.fixture
def environment():
    c = sqlite3.connect(":memory:")

    try:
        c.execute("PRAGMA foreign_keys=ON")

        c.execute("""
            CREATE TABLE users (
                user_id TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL,
                digest TEXT NOT NULL
            )
        """)

        c.executemany(
            "INSERT INTO users VALUES (?,?,?)",
            [
                (ADMIN, "01", "active"),
                (VIEWER, "02", "active"),
                (LIMITED, "03", "active"),
                (DISABLED, "01", "!disabled"),
            ],
        )

        c.commit()
        c.execute("BEGIN IMMEDIATE")

        install_department_schema(c)
        install_department_permission_schema(c)

        first = insert_department(
            c, ADMIN, "Engineering", now=NOW
        )
        second = insert_department(
            c, ADMIN, "Quality", now=NOW
        )

        c.commit()

        yield c, first.department_id, second.department_id

    finally:
        c.close()


@pytest.fixture
def granted(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    permission_id = grant_department_permission(
        c, ADMIN, first, rule(),
        reason="Approved engineering access",
        now=NOW,
    )

    c.commit()

    return c, first, second, permission_id


@pytest.mark.parametrize(
    "scope,effect",
    list(product(Scope, Effect)),
)
@pytest.mark.parametrize("temporary", [True, False])
def test_permission_creation(
    environment, scope, effect, temporary
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    permission_id = grant_department_permission(
        c, ADMIN, first,
        rule(scope, effect),
        reason="Approved access policy",
        description="Engineering records",
        expires_at=LATER if temporary else None,
        now=NOW,
    )

    c.commit()

    rows = list_department_permissions(c, first)

    assert len(rows) == 1
    assert rows[0][0] == permission_id
    assert rows[0][1] == first
    assert rows[0][2] == scope.value
    assert rows[0][3] == TARGETS[scope]
    assert rows[0][4] == effect.value
    assert rows[0][5] == "Engineering records"
    assert rows[0][6] == "Approved access policy"
    assert rows[0][7] == ADMIN
    assert datetime.fromisoformat(rows[0][8]) == NOW

    if temporary:
        assert datetime.fromisoformat(rows[0][9]) == LATER
    else:
        assert rows[0][9] is None

    assert list_department_permissions(c, second) == []


@pytest.mark.parametrize(
    "actor",
    [VIEWER, LIMITED, DISABLED, MISSING, None, ""],
)
def test_unauthorized_grant(environment, actor):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentAuthorizationError):
        grant_department_permission(
            c, actor, first, rule(),
            reason="Unauthorized",
            now=NOW,
        )

    assert list_department_permissions(c, first) == []

    c.rollback()


@pytest.mark.parametrize(
    "reason",
    ["", " ", None, True, 1, [], "x"*2001, "text\x00"],
)
def test_invalid_reason(environment, reason):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(ValueError):
        grant_department_permission(
            c, ADMIN, first, rule(),
            reason=reason,
            now=NOW,
        )

    assert list_department_permissions(c, first) == []

    c.rollback()


@pytest.mark.parametrize(
    "expiration",
    [
        NOW,
        NOW - timedelta(seconds=1),
        datetime(2026, 1, 2),
        "2026-01-02",
        True,
    ],
)
def test_invalid_expiration(environment, expiration):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(ValueError):
        grant_department_permission(
            c, ADMIN, first, rule(),
            reason="Approved",
            expires_at=expiration,
            now=NOW,
        )

    assert list_department_permissions(c, first) == []

    c.rollback()


def test_duplicate_rule_blocked(granted):
    c, first, second, permission_id = granted

    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        grant_department_permission(
            c, ADMIN, first, rule(),
            reason="Duplicate",
            now=NOW,
        )

    assert len(list_department_permissions(c, first)) == 1

    c.rollback()


def test_allow_and_deny_can_coexist(granted):
    c, first, second, permission_id = granted

    c.execute("BEGIN IMMEDIATE")

    grant_department_permission(
        c, ADMIN, first,
        rule(effect=Effect.DENY),
        reason="Explicit restriction",
        now=NOW,
    )

    c.commit()

    assert {
        row[4]
        for row in list_department_permissions(c, first)
    } == {"ALLOW", "DENY"}


def test_inactive_department_blocked(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    change_department_status(
        c, ADMIN, first, False, now=NOW
    )

    with pytest.raises(DepartmentPermissionError):
        grant_department_permission(
            c, ADMIN, first, rule(),
            reason="Approved",
            now=NOW,
        )

    c.rollback()


def test_missing_department_blocked(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentPermissionError):
        grant_department_permission(
            c, ADMIN, MISSING, rule(),
            reason="Approved",
            now=NOW,
        )

    c.rollback()


def test_individual_origin_rejected(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(ValueError):
        grant_department_permission(
            c, ADMIN, first,
            rule(origin=Origin.INDIVIDUAL),
            reason="Approved",
            now=NOW,
        )

    c.rollback()


@pytest.mark.parametrize(
    "field,value",
    [
        ("department_id", MISSING),
        ("scope", "unknown"),
        ("target", "43"),
        ("effect", "DENY"),
        ("description", "Changed"),
        ("reason", "Changed"),
        ("granted_by", VIEWER),
        ("created_at", "2025-01-01"),
        ("expires_at", "2027-01-01"),
        ("id", 999),
    ],
)
def test_permission_immutable(granted, field, value):
    c, first, second, permission_id = granted

    before = list_department_permissions(c, first)

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            f"UPDATE department_permissions SET {field}=? "
            "WHERE id=?",
            (value, permission_id),
        )

    c.rollback()

    assert list_department_permissions(c, first) == before


@pytest.mark.parametrize("collision", ["id", "rule"])
def test_replace_blocked(granted, collision):
    c, first, second, permission_id = granted

    c.execute("PRAGMA recursive_triggers=OFF")

    before = list_department_permissions(c, first)
    row = list(before[0])

    if collision == "id":
        row[3] = "43"
    else:
        row[0] = 999

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            "INSERT OR REPLACE INTO department_permissions "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            row,
        )

    c.rollback()

    assert list_department_permissions(c, first) == before


@pytest.mark.parametrize(
    "index,value",
    [
        (1, MISSING),
        (2, "invalid"),
        (3, ""),
        (4, "invalid"),
        (6, ""),
        (7, MISSING),
        (9, "2025-01-01T00:00:00.000000+00:00"),
    ],
)
def test_database_constraints(granted, index, value):
    c, first, second, permission_id = granted

    row = list(list_department_permissions(c, first)[0])

    row[0] = 999
    row[3] = "43"
    row[index] = value

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            "INSERT INTO department_permissions "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            row,
        )

    c.rollback()


def test_transaction_required(environment):
    c, first, second = environment

    with pytest.raises(DepartmentPersistenceError):
        grant_department_permission(
            c, ADMIN, first, rule(),
            reason="Approved",
            now=NOW,
        )


def test_grant_rollback(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    grant_department_permission(
        c, ADMIN, first, rule(),
        reason="Approved",
        now=NOW,
    )

    c.rollback()

    assert list_department_permissions(c, first) == []


def test_department_deactivation_preserves_rules(granted):
    c, first, second, permission_id = granted

    before = list_department_permissions(c, first)

    c.execute("BEGIN IMMEDIATE")

    change_department_status(
        c, ADMIN, first, False, now=NOW
    )

    c.commit()

    assert list_department_permissions(c, first) == before


def test_schema_integrity(granted):
    c, first, second, permission_id = granted

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    indexes = {
        row[1]
        for row in c.execute(
            "PRAGMA index_list(department_permissions)"
        )
    }

    assert {
        "idx_department_permissions_department",
        "idx_department_permissions_scope_target",
        "idx_department_permissions_granted_by",
        "idx_department_permissions_expiration",
    } <= indexes
