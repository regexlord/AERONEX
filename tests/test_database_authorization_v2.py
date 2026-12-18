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
from backend.permissions.database_authorization import (
    authorize_record,
    valid_record_id,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
VIEWER = "22345678-1234-4234-8234-123456789abc"
LIMITED = "32345678-1234-4234-8234-123456789abc"
DISABLED = "42345678-1234-4234-8234-123456789abc"
MISSING = "52345678-1234-4234-8234-123456789abc"

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=1)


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
            CREATE TABLE records (
                id INTEGER PRIMARY KEY,
                kind TEXT NOT NULL,
                code TEXT NOT NULL
            )
        """)

        c.executemany(
            "INSERT INTO records VALUES (?,?,?)",
            [
                (41, "topic", "ROOT-01"),
                (42, "document", "ROOT-01-02"),
                (43, "image", "ROOT-01-03"),
                (44, "document", "ROOT-02-01"),
                (45, "document", "ROOT-010-01"),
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
                    ON DELETE CASCADE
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

        assign_user_department(
            c, ADMIN, LIMITED, first.department_id
        )

        c.commit()

        yield c, first.department_id, second.department_id

    finally:
        c.close()


def allowed(c, record_id=42, user_id=LIMITED, now=NOW):
    return authorize_record(
        c, user_id, record_id, now=now
    )


def individual(c, scope="record", target="42"):
    c.execute(
        "INSERT INTO user_permissions VALUES (?,?,?)",
        (LIMITED, scope, target),
    )


def department(
    c,
    department_id,
    effect=Effect.ALLOW,
    scope=Scope.RECORD,
    target="42",
    expiration=None,
):
    return grant_department_permission(
        c,
        ADMIN,
        department_id,
        PermissionRule(
            scope,
            target,
            effect,
            Origin.DEPARTMENT,
        ),
        reason="Integration test policy",
        expires_at=expiration,
        now=NOW,
    )


@pytest.mark.parametrize(
    "scope,target,expected",
    [
        ("record", "42", {42}),
        ("category", "document", {42, 44, 45}),
        ("branch", "ROOT-01", {41, 42, 43}),
    ],
)
def test_individual_scope_access(
    environment, scope, target, expected
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")
    individual(c, scope, target)

    actual = {
        record_id
        for record_id in range(41, 46)
        if allowed(c, record_id)
    }

    assert actual == expected


@pytest.mark.parametrize(
    "scope,target,expected",
    [
        (Scope.RECORD, "42", {42}),
        (Scope.CATEGORY, "document", {42, 44, 45}),
        (Scope.BRANCH, "ROOT-01", {41, 42, 43}),
    ],
)
def test_department_scope_access(
    environment, scope, target, expected
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    department(
        c, first, scope=scope, target=target
    )

    actual = {
        record_id
        for record_id in range(41, 46)
        if allowed(c, record_id)
    }

    assert actual == expected


@pytest.mark.parametrize(
    "individual_scope,individual_target",
    [
        ("record", "42"),
        ("category", "document"),
        ("branch", "ROOT-01"),
    ],
)
@pytest.mark.parametrize(
    "department_scope,department_target",
    [
        (Scope.RECORD, "42"),
        (Scope.CATEGORY, "document"),
        (Scope.BRANCH, "ROOT-01"),
    ],
)
def test_cross_scope_deny(
    environment,
    individual_scope,
    individual_target,
    department_scope,
    department_target,
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    individual(
        c, individual_scope, individual_target
    )

    department(
        c, first,
        effect=Effect.DENY,
        scope=department_scope,
        target=department_target,
    )

    assert not allowed(c)


def test_department_allow_deny_conflict(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    department(c, first, Effect.ALLOW)
    department(c, first, Effect.DENY)

    assert not allowed(c)


def test_nonmatching_deny(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    individual(c)

    department(
        c, first, Effect.DENY, target="43"
    )

    assert allowed(c)


def test_default_deny(environment):
    c, first, second = environment

    c.execute("BEGIN")

    assert all(
        not allowed(c, record_id)
        for record_id in range(41, 46)
    )


@pytest.mark.parametrize(
    "effect,has_individual,active,expired",
    [
        (Effect.ALLOW, False, True, False),
        (Effect.DENY, True, False, True),
        (Effect.ALLOW, True, True, True),
        (Effect.DENY, False, False, False),
    ],
)
def test_expiration_policy(
    environment,
    effect,
    has_individual,
    active,
    expired,
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    if has_individual:
        individual(c)

    department(
        c, first,
        effect=effect,
        expiration=LATER,
    )

    assert allowed(
        c, now=LATER-timedelta(microseconds=1)
    ) is active

    assert allowed(c, now=LATER) is expired

    assert allowed(
        c, now=LATER+timedelta(seconds=1)
    ) is expired

    assert c.execute(
        "SELECT COUNT(*) FROM department_permissions"
    ).fetchone()[0] == 1


@pytest.mark.parametrize(
    "effect,has_individual,active,inactive",
    [
        (Effect.ALLOW, False, True, False),
        (Effect.DENY, True, False, True),
    ],
)
def test_department_status_policy(
    environment,
    effect,
    has_individual,
    active,
    inactive,
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    if has_individual:
        individual(c)

    department(c, first, effect)

    assert allowed(c) is active

    change_department_status(
        c, ADMIN, first, False, now=NOW
    )

    assert allowed(c) is inactive

    change_department_status(
        c, ADMIN, first, True, now=NOW
    )

    assert allowed(c) is active


def test_transfer_next_transaction(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    department(c, first, target="42")
    department(c, second, target="43")
    individual(c, target="44")

    c.commit()
    c.execute("BEGIN")

    assert allowed(c, 42)
    assert not allowed(c, 43)
    assert allowed(c, 44)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, second
    )

    c.commit()
    c.execute("BEGIN")

    assert not allowed(c, 42)
    assert allowed(c, 43)
    assert allowed(c, 44)


def test_membership_removal(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    department(c, first, target="42")
    individual(c, target="44")

    assert allowed(c, 42)

    remove_user_department(c, ADMIN, LIMITED)

    assert not allowed(c, 42)
    assert allowed(c, 44)


def test_transfer_rollback(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    department(c, first, target="42")
    department(c, second, target="43")

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, second
    )

    assert not allowed(c, 42)
    assert allowed(c, 43)

    c.rollback()
    c.execute("BEGIN")

    assert allowed(c, 42)
    assert not allowed(c, 43)


@pytest.mark.parametrize("user_id", [ADMIN, VIEWER])
def test_unrestricted_roles(environment, user_id):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, user_id, first
    )

    department(
        c, first, Effect.DENY,
        scope=Scope.CATEGORY,
        target="document",
    )

    assert all(
        allowed(c, record_id, user_id)
        for record_id in range(41, 46)
    )

    assert not allowed(c, 999, user_id)


@pytest.mark.parametrize(
    "user_id",
    [DISABLED, MISSING, None, "", True, 1],
)
def test_invalid_identity_denied(environment, user_id):
    c, first, second = environment

    c.execute("BEGIN")

    assert not allowed(c, user_id=user_id)


@pytest.mark.parametrize(
    "operation",
    ["disable", "delete", "invalid_role"],
)
def test_identity_change(environment, operation):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    department(c, first)
    individual(c)

    assert allowed(c)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    if operation == "disable":
        c.execute(
            "UPDATE users SET digest='!disabled' "
            "WHERE user_id=?",
            (LIMITED,),
        )

    elif operation == "delete":
        c.execute(
            "DELETE FROM users WHERE user_id=?",
            (LIMITED,),
        )

    else:
        c.execute(
            "UPDATE users SET role='99' "
            "WHERE user_id=?",
            (LIMITED,),
        )

    c.commit()
    c.execute("BEGIN")

    assert not allowed(c)


@pytest.mark.parametrize(
    "record_id",
    [
        None, True, False, 0, -1, "42", 42.0,
        [], {}, 9223372036854775808,
    ],
)
def test_invalid_record_identity(
    environment, record_id
):
    c, first, second = environment

    c.execute("BEGIN")

    assert not valid_record_id(record_id)
    assert not allowed(c, record_id, ADMIN)


def test_record_id_boundary():
    assert valid_record_id(1)
    assert valid_record_id(9223372036854775807)


@pytest.mark.parametrize(
    "user_id", [ADMIN, VIEWER, LIMITED]
)
def test_missing_record(environment, user_id):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    individual(c, target="999")

    assert not allowed(c, 999, user_id)


@pytest.mark.parametrize(
    "kind,code",
    [
        ("unknown", "ROOT-01"),
        ("document", ""),
        ("document", " ROOT-01"),
    ],
)
def test_malformed_record(
    environment, kind, code
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "UPDATE records SET kind=?,code=? WHERE id=42",
        (kind, code),
    )

    individual(c)

    assert not allowed(c)
    assert not allowed(c, user_id=ADMIN)


def test_canonical_database_record_used(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    individual(c, "category", "document")

    assert allowed(c)

    c.execute(
        "UPDATE records SET kind='image' WHERE id=42"
    )

    assert not allowed(c)


def test_malformed_legacy_rule_denied(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    individual(c)
    individual(c, "invalid", "42")

    assert not allowed(c)


def test_malformed_department_rule_denied(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    individual(c)

    c.execute(
        "INSERT INTO department_permissions "
        "(department_id,scope,target,effect,reason,"
        "granted_by,created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (
            first,
            "record",
            "42",
            "DENY",
            "Corrupt test fixture",
            ADMIN,
            "invalid",
        ),
    )

    assert not allowed(c)


@pytest.mark.parametrize(
    "table",
    [
        "user_permissions",
        "department_permissions",
        "records",
    ],
)
def test_missing_table_fails_closed(
    environment, table
):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    individual(c)
    department(c, first)

    c.execute(f"DROP TABLE {table}")

    assert not allowed(c)


def test_no_transaction_denied(environment):
    c, first, second = environment

    assert not allowed(c, user_id=ADMIN)


def test_foreign_keys_disabled_denied(environment):
    c, first, second = environment

    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN")

    assert not allowed(c, user_id=ADMIN)


def test_closed_connection_denied():
    c = sqlite3.connect(":memory:")
    c.close()

    assert not allowed(c, user_id=ADMIN)


def test_resolver_exception_denied(
    environment, monkeypatch
):
    import backend.permissions.database_authorization as module

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")
    individual(c)

    def fail(*args, **kwargs):
        raise RuntimeError("Injected resolver failure")

    monkeypatch.setattr(
        module, "evaluate_permission_rules", fail
    )

    assert not allowed(c)


def test_read_only_authorization(environment):
    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")
    department(c, first)

    c.commit()
    c.execute("PRAGMA query_only=ON")
    c.execute("BEGIN")

    before = c.total_changes

    assert allowed(c)
    assert not allowed(c, 43)
    assert c.total_changes == before


def test_database_integrity(environment):
    c, first, second = environment

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
