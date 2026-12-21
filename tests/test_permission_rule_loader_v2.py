from datetime import datetime, timedelta, timezone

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
)
from backend.permissions.department_association import (
    install_department_association_schema,
    assign_user_department,
    remove_user_department,
)
from backend.permissions.department_permission_repository import (
    install_department_permission_schema,
    grant_department_permission,
)
from backend.permissions.rule_loader import (
    PermissionLoadingError,
    parse_permission_timestamp,
    permission_is_active,
    load_effective_permission_rules,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
VIEWER = "22345678-1234-4234-8234-123456789abc"
LIMITED = "32345678-1234-4234-8234-123456789abc"
DISABLED = "42345678-1234-4234-8234-123456789abc"
MISSING = "52345678-1234-4234-8234-123456789abc"

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=1)


def department_rule(
    effect=Effect.ALLOW,
    target="42",
):
    return PermissionRule(
        Scope.RECORD,
        target,
        effect,
        Origin.DEPARTMENT,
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
                (DISABLED, "03", "!disabled"),
            ],
        )

        c.execute("""
            CREATE TABLE user_permissions (
                user_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                target TEXT NOT NULL,
                UNIQUE(user_id,scope,target),
                FOREIGN KEY(user_id)
                    REFERENCES users(user_id)
            )
        """)

        c.commit()
        c.execute("BEGIN IMMEDIATE")

        install_department_schema(c)
        install_department_association_schema(c)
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


def load(c, user_id=LIMITED, now=NOW):
    return load_effective_permission_rules(
        c, user_id, now=now
    )


def grant(c, department_id, rule, expiration=None):
    return grant_department_permission(
        c,
        ADMIN,
        department_id,
        rule,
        reason="Approved test permission",
        expires_at=expiration,
        now=NOW,
    )


@pytest.mark.parametrize(
    "offset,expected",
    [
        (-1, False),
        (0, True),
        (1, True),
        (3599, True),
        (3600, False),
        (3601, False),
    ],
)
def test_temporary_permission_boundary(offset, expected):
    assert permission_is_active(
        NOW.isoformat(),
        LATER.isoformat(),
        now=NOW + timedelta(seconds=offset),
    ) is expected


@pytest.mark.parametrize(
    "offset,expected",
    [(-1, False), (0, True), (1, True), (86400, True)],
)
def test_permanent_permission_boundary(offset, expected):
    assert permission_is_active(
        NOW.isoformat(),
        None,
        now=NOW + timedelta(seconds=offset),
    ) is expected


@pytest.mark.parametrize(
    "value",
    [
        None,
        1,
        True,
        "",
        "invalid",
        "2026-01-01",
        "2026-01-01T00:00:00",
    ],
)
def test_invalid_timestamp(value):
    with pytest.raises(ValueError):
        parse_permission_timestamp(value)


@pytest.mark.parametrize(
    "expiration",
    [
        NOW.isoformat(),
        (NOW - timedelta(seconds=1)).isoformat(),
    ],
)
def test_invalid_lifetime(expiration):
    with pytest.raises(ValueError):
        permission_is_active(
            NOW.isoformat(), expiration, now=NOW
        )


def test_timezone_normalization():
    value = "2026-01-01T03:00:00+03:00"

    assert parse_permission_timestamp(value) == NOW


def test_exact_expiration_microsecond():
    assert permission_is_active(
        NOW.isoformat(),
        LATER.isoformat(),
        now=LATER - timedelta(microseconds=1),
    )

    assert not permission_is_active(
        NOW.isoformat(),
        LATER.isoformat(),
        now=LATER,
    )


def test_empty_rules(environment):
    c, first, second = environment

    c.execute("BEGIN")

    loaded = load(c)

    assert loaded.user_id == LIMITED
    assert loaded.role == "03"
    assert loaded.department_id is None
    assert loaded.individual_rules == ()
    assert loaded.department_rules == ()
    assert loaded.evaluated_at == NOW


@pytest.mark.parametrize(
    "scope,target",
    [
        ("category", "document"),
        ("branch", "ROOT-01"),
        ("record", "42"),
    ],
)
def test_legacy_individual_allow(
    environment, scope, target
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "INSERT INTO user_permissions VALUES (?,?,?)",
        (LIMITED, scope, target),
    )

    loaded = load(c)

    assert loaded.individual_rules == (
        PermissionRule(
            Scope(scope),
            target,
            Effect.ALLOW,
            Origin.INDIVIDUAL,
        ),
    )


@pytest.mark.parametrize("effect", list(Effect))
def test_department_rule_loading(environment, effect):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    grant(c, first, department_rule(effect))

    loaded = load(c)

    assert loaded.department_id == first
    assert loaded.department_rules == (
        department_rule(effect),
    )


@pytest.mark.parametrize("effect", list(Effect))
def test_expired_department_rule_excluded(
    environment, effect
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    grant(
        c, first,
        department_rule(effect),
        LATER,
    )

    assert len(load(c).department_rules) == 1

    assert load(
        c, now=LATER
    ).department_rules == ()

    assert load(
        c, now=LATER + timedelta(seconds=1)
    ).department_rules == ()

    assert c.execute(
        "SELECT COUNT(*) FROM department_permissions"
    ).fetchone()[0] == 1


def test_future_permission_excluded(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    grant(c, first, department_rule())

    assert load(
        c, now=NOW-timedelta(seconds=1)
    ).department_rules == ()


def test_department_isolation(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    grant(c, first, department_rule(target="42"))
    grant(c, second, department_rule(target="43"))

    assert load(c).department_rules == (
        department_rule(target="42"),
    )


def test_department_transfer(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    grant(c, first, department_rule(target="42"))
    grant(c, second, department_rule(target="43"))

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    c.commit()
    c.execute("BEGIN")

    assert load(c).department_rules == (
        department_rule(target="42"),
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, second
    )

    c.commit()
    c.execute("BEGIN")

    assert load(c).department_rules == (
        department_rule(target="43"),
    )


def test_membership_removal(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    grant(c, first, department_rule())

    remove_user_department(
        c, ADMIN, LIMITED
    )

    loaded = load(c)

    assert loaded.department_id is None
    assert loaded.department_rules == ()


@pytest.mark.parametrize("effect", list(Effect))
def test_deactivation_and_reactivation(
    environment, effect
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    grant(c, first, department_rule(effect))

    change_department_status(
        c, ADMIN, first, False, now=NOW
    )

    assert load(c).department_id is None
    assert load(c).department_rules == ()

    change_department_status(
        c, ADMIN, first, True, now=NOW
    )

    assert load(c).department_rules == (
        department_rule(effect),
    )


def test_reactivation_does_not_restore_expired_rule(
    environment
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    grant(c, first, department_rule(), LATER)

    change_department_status(
        c, ADMIN, first, False, now=NOW
    )

    change_department_status(
        c, ADMIN, first, True, now=LATER
    )

    assert load(
        c, now=LATER
    ).department_rules == ()


@pytest.mark.parametrize(
    "user_id",
    [DISABLED, MISSING, None, "", 1, True],
)
def test_invalid_or_disabled_identity(
    environment, user_id
):
    c, first, second = environment

    c.execute("BEGIN")

    with pytest.raises(PermissionLoadingError):
        load(c, user_id=user_id)


@pytest.mark.parametrize(
    "user_id,role",
    [(ADMIN, "01"), (VIEWER, "02")],
)
def test_unrestricted_role_loading(
    environment, user_id, role
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, user_id, first
    )

    grant(c, first, department_rule(Effect.DENY))

    loaded = load(c, user_id=user_id)

    assert loaded.role == role
    assert loaded.individual_rules == ()
    assert loaded.department_rules == ()


def test_invalid_role_rejected(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "UPDATE users SET role='99' WHERE user_id=?",
        (LIMITED,),
    )

    with pytest.raises(PermissionLoadingError):
        load(c)


@pytest.mark.parametrize(
    "scope,target",
    [
        ("invalid", "42"),
        ("record", ""),
        ("record", " 42 "),
    ],
)
def test_malformed_legacy_rule(
    environment, scope, target
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "INSERT INTO user_permissions VALUES (?,?,?)",
        (LIMITED, scope, target),
    )

    with pytest.raises(PermissionLoadingError):
        load(c)


def test_malformed_department_timestamp(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    c.execute(
        "INSERT INTO department_permissions "
        "(department_id,scope,target,effect,reason,"
        "granted_by,created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (
            first,
            "record",
            "42",
            "ALLOW",
            "Corrupt timestamp fixture",
            ADMIN,
            "invalid",
        ),
    )

    with pytest.raises(PermissionLoadingError):
        load(c)


def test_missing_schema_rejected(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")
    c.execute("DROP TABLE user_permissions")

    with pytest.raises(PermissionLoadingError):
        load(c)


def test_transaction_required(environment):
    c, first, second = environment

    with pytest.raises(PermissionLoadingError):
        load(c)


def test_foreign_keys_required(environment):
    c, first, second = environment

    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN")

    with pytest.raises(PermissionLoadingError):
        load(c)


def test_loader_does_not_write(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    grant(c, first, department_rule())

    c.commit()
    c.execute("PRAGMA query_only=ON")
    c.execute("BEGIN")

    before = c.total_changes

    loaded = load(c)

    assert len(loaded.department_rules) == 1
    assert c.total_changes == before


def test_loaded_rules_immutable(environment):
    c, first, second = environment

    c.execute("BEGIN")

    loaded = load(c)

    with pytest.raises(AttributeError):
        loaded.role = "01"
