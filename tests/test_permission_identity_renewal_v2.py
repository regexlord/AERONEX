from datetime import datetime, timezone, timedelta

import pytest

from backend.database.provider import sqlite3

from backend.permissions.model import (
    PermissionRule,
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
)
from backend.permissions.department_repository import (
    install_department_schema,
    insert_department,
)
from backend.permissions.department_association import (
    install_department_association_schema,
)
from backend.permissions.record_identity import (
    install_record_identity_protection,
)
from backend.permissions.permission_renewal import (
    install_renewal_permission_schema,
)
from backend.permissions.branch_binding import (
    install_branch_binding_schema,
    load_branch_binding,
    binding_table,
)
from backend.permissions.branch_identity import (
    branch_identity_state,
    BranchIdentityError,
)
from backend.permissions.permission_lifecycle import (
    table_names,
    revoke_permission,
    PermissionLifecycleError,
)
from backend.permissions.identity_renewal import (
    grant_permission_by_identity,
)


pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
LIMITED = "22345678-1234-4234-8234-123456789abc"

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=1)


@pytest.fixture(params=[False, True])
def environment(request):
    c = sqlite3.connect(":memory:")
    c.execute("PRAGMA foreign_keys=ON")
    c.execute(
        "PRAGMA recursive_triggers="
        + ("ON" if request.param else "OFF")
    )

    c.execute(
        "CREATE TABLE users("
        "user_id TEXT NOT NULL UNIQUE,"
        "role TEXT NOT NULL,digest TEXT NOT NULL)"
    )

    c.executemany(
        "INSERT INTO users VALUES (?,?,?)",
        [(ADMIN,"01","active"),(LIMITED,"03","active")],
    )

    c.execute(
        "CREATE TABLE records("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "code TEXT NOT NULL,kind TEXT NOT NULL)"
    )

    c.execute(
        "INSERT INTO records VALUES (1,'ROOT-01','topic')"
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    install_department_schema(c)
    install_department_association_schema(c)

    department = insert_department(
        c, ADMIN, "Engineering", now=NOW
    )

    install_record_identity_protection(c)
    install_renewal_permission_schema(c)
    install_branch_binding_schema(c)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    try:
        yield c, department.department_id
    finally:
        c.close()


@pytest.fixture(params=list(PermissionOrigin))
def origin(request):
    return request.param


@pytest.fixture(params=list(PermissionEffect))
def effect(request):
    return request.param


def grant(
    environment, origin, effect,
    *, now=NOW, expires_at=None,
    actor=ADMIN,
    scope=PermissionScope.BRANCH,
    target="ROOT-01",
):
    c, department_id = environment

    subject = (
        LIMITED
        if origin is PermissionOrigin.INDIVIDUAL
        else department_id
    )

    result = grant_permission_by_identity(
        c, actor, subject,
        PermissionRule(scope,target,effect,origin),
        reason="Approved permission",
        now=now,
        expires_at=expires_at,
    )

    return (
        result.permission_id
        if origin is PermissionOrigin.INDIVIDUAL
        else result
    )


def recreate(c):
    c.execute("DELETE FROM records WHERE id=1")

    return c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    ).lastrowid


def count_permissions(c, origin):
    parent, _ = table_names(origin)

    return c.execute(
        f"SELECT COUNT(*) FROM {parent}"
    ).fetchone()[0]


def test_initial_binding(environment, origin, effect):
    c, _ = environment

    permission_id = grant(environment, origin, effect)

    assert load_branch_binding(
        c, origin, permission_id
    ).record_id == 1


def test_active_overlap(environment, origin, effect):
    c, _ = environment

    grant(environment, origin, effect)

    with pytest.raises(PermissionLifecycleError):
        grant(environment, origin, effect, now=LATER)

    assert count_permissions(c, origin) == 1


def test_pending_overlap(environment, origin, effect):
    c, _ = environment

    grant(environment, origin, effect, now=LATER)

    with pytest.raises(PermissionLifecycleError):
        grant(environment, origin, effect, now=NOW)

    assert count_permissions(c, origin) == 1


def test_expired_renewal(environment, origin, effect):
    c, _ = environment

    old = grant(
        environment, origin, effect, expires_at=LATER
    )

    new = grant(
        environment, origin, effect, now=LATER
    )

    assert old != new

    assert load_branch_binding(
        c, origin, old
    ) == load_branch_binding(c, origin, new)


def test_revoked_renewal(environment, origin, effect):
    c, _ = environment

    old = grant(environment, origin, effect)

    revoke_permission(
        c, ADMIN, origin, old,
        reason="Withdrawn",
        now=LATER,
    )

    new = grant(
        environment, origin, effect, now=LATER
    )

    assert old != new
    assert count_permissions(c, origin) == 2


def test_recreated_branch(environment, origin, effect):
    c, _ = environment

    old_id = grant(environment, origin, effect)
    old = load_branch_binding(c, origin, old_id)

    new_record = recreate(c)

    new_id = grant(
        environment, origin, effect, now=LATER
    )

    new = load_branch_binding(c, origin, new_id)

    assert old_id != new_id
    assert old.record_id != new.record_id
    assert new.record_id == new_record

    assert branch_identity_state(c, old) == "RETIRED"
    assert branch_identity_state(c, new) == "ACTIVE"

    assert load_branch_binding(
        c, origin, old_id
    ) == old

    assert count_permissions(c, origin) == 2


def test_recreated_branch_overlap(
    environment, origin, effect
):
    c, _ = environment

    grant(environment, origin, effect)
    recreate(c)

    grant(environment, origin, effect, now=LATER)

    with pytest.raises(PermissionLifecycleError):
        grant(environment, origin, effect, now=LATER)

    assert count_permissions(c, origin) == 2


def test_opposite_effect(environment, origin):
    c, _ = environment

    allow = grant(
        environment, origin, PermissionEffect.ALLOW
    )

    deny = grant(
        environment, origin, PermissionEffect.DENY
    )

    assert allow != deny

    assert load_branch_binding(
        c, origin, allow
    ) == load_branch_binding(c, origin, deny)


def test_missing_binding_fails_closed(
    environment, origin, effect
):
    c, _ = environment

    permission_id = grant(environment, origin, effect)
    table = binding_table(origin)

    # Deliberately corrupt an isolated test database.
    c.execute(f"DROP TRIGGER {table}_no_delete")
    c.execute(
        f"DELETE FROM {table} WHERE permission_id=?",
        (permission_id,),
    )

    recreate(c)

    with pytest.raises(BranchIdentityError):
        grant(environment, origin, effect, now=LATER)

    assert count_permissions(c, origin) == 1


def test_changed_live_identity_fails_closed(
    environment, origin, effect
):
    c, _ = environment

    grant(environment, origin, effect)

    c.execute(
        "UPDATE records SET code='ROOT-02' WHERE id=1"
    )

    c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    )

    with pytest.raises(BranchIdentityError):
        grant(environment, origin, effect, now=LATER)

    assert count_permissions(c, origin) == 1


def test_missing_target(environment, origin, effect):
    c, _ = environment

    c.execute("DELETE FROM records WHERE id=1")

    with pytest.raises(BranchIdentityError):
        grant(environment, origin, effect)

    assert count_permissions(c, origin) == 0


def test_ambiguous_target(environment, origin, effect):
    c, _ = environment

    c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    )

    with pytest.raises(BranchIdentityError):
        grant(environment, origin, effect)

    assert count_permissions(c, origin) == 0


def test_unauthorized_actor(environment, origin, effect):
    c, _ = environment

    from backend.permissions.department_repository import (
        DepartmentAuthorizationError,
    )

    with pytest.raises(DepartmentAuthorizationError):
        grant(
            environment, origin, effect,
            actor=LIMITED,
        )

    assert count_permissions(c, origin) == 0


@pytest.mark.parametrize(
    "scope,target",
    [
        (PermissionScope.CATEGORY,"document"),
        (PermissionScope.RECORD,"1"),
    ],
)
def test_nonbranch_compatibility(
    environment, origin, effect, scope, target
):
    c, _ = environment

    args = dict(scope=scope,target=target)

    grant(environment, origin, effect, **args)

    with pytest.raises(PermissionLifecycleError):
        grant(
            environment, origin, effect,
            now=LATER, **args
        )

    assert count_permissions(c, origin) == 1


def test_transaction_rollback(environment, origin, effect):
    c, _ = environment

    grant(environment, origin, effect)

    c.rollback()
    c.execute("BEGIN")

    assert count_permissions(c, origin) == 0

    table = binding_table(origin)

    assert c.execute(
        f"SELECT COUNT(*) FROM {table}"
    ).fetchone()[0] == 0


def test_missing_schema(environment, origin):
    c, _ = environment

    table = binding_table(origin)
    c.execute(f"DROP TABLE {table}")

    with pytest.raises(PermissionLifecycleError):
        grant(environment, origin, PermissionEffect.ALLOW)

    assert count_permissions(c, origin) == 0


def test_failed_binding_verification_rolls_back(
    environment, origin, effect, monkeypatch
):
    c, _ = environment

    from backend.permissions import identity_renewal

    def fail(*args, **kwargs):
        raise BranchIdentityError("Injected binding failure")

    monkeypatch.setattr(
        identity_renewal, "load_branch_binding", fail
    )

    with pytest.raises(BranchIdentityError):
        grant(environment, origin, effect)

    assert count_permissions(c, origin) == 0

    table = binding_table(origin)

    assert c.execute(
        f"SELECT COUNT(*) FROM {table}"
    ).fetchone()[0] == 0

    assert c.in_transaction


def test_integrity(environment):
    c, _ = environment

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
