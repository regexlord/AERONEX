"""End-to-end candidate permission lifecycle regression.

Exercise real grant and revocation functions.
No production session or API integration.
"""

from datetime import timedelta

import pytest

from test_batch_authorization_v9 import (
    candidate,
    DEPARTMENT,
)

from backend.permissions.model import (
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
    PermissionRule,
)

from backend.permissions.identity_renewal import (
    grant_permission_by_identity,
)

from backend.permissions.permission_lifecycle import (
    revoke_permission,
    load_permission_metadata,
    table_names,
    PermissionLifecycleError,
)

from backend.permissions.permission_metadata import (
    permission_status,
    PermissionStatus,
)

from backend.permissions.department_repository import (
    DepartmentAuthorizationError,
)

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)

from backend.permissions.navigation import (
    build_navigation,
)

ORIGINS = tuple(PermissionOrigin)

TARGETS = (
    (PermissionScope.CATEGORY, "document"),
    (PermissionScope.RECORD, "8"),
    (PermissionScope.BRANCH, "ROOT"),
)


def subject_for(data, origin):
    return (
        data[3]
        if origin is PermissionOrigin.INDIVIDUAL
        else DEPARTMENT
    )


def make_rule(origin, scope, target, effect="ALLOW"):
    return PermissionRule(
        scope,
        target,
        PermissionEffect(effect),
        origin,
    )


def grant_real(
    data,
    origin,
    scope,
    target,
    *,
    effect="ALLOW",
    actor=None,
    now=None,
    expires_at=None,
    reason="Lifecycle verification",
):
    c, admin, viewer, limited, current = data

    result = grant_permission_by_identity(
        c,
        admin if actor is None else actor,
        subject_for(data, origin),
        make_rule(origin, scope, target, effect),
        reason=reason,
        description="Lifecycle regression",
        expires_at=expires_at,
        now=current if now is None else now,
    )

    return (
        result.permission_id
        if origin is PermissionOrigin.INDIVIDUAL
        else result
    )


def revoke_real(
    data,
    origin,
    permission_id,
    *,
    actor=None,
    now=None,
    reason="Lifecycle revocation",
):
    c, admin, viewer, limited, current = data

    return revoke_permission(
        c,
        admin if actor is None else actor,
        origin,
        permission_id,
        reason=reason,
        now=current if now is None else now,
    )


def snapshot(c):
    tables = (
        "individual_permissions_v2",
        "department_permissions",
        "individual_permission_revocations",
        "department_permission_revocations",
        "individual_permissions_v2_branch_bindings",
        "department_permissions_branch_bindings",
    )

    return tuple(
        (
            table,
            tuple(
                tuple(row)
                for row in c.execute(
                    f"SELECT * FROM main.{table} ORDER BY 1"
                )
            ),
        )
        for table in tables
    )


def decisions(data, now=None):
    c, admin, viewer, limited, current = data

    ids = tuple(
        row[0]
        for row in c.execute(
            "SELECT id FROM main.records ORDER BY id"
        )
    )

    return authorize_records_v9(
        c,
        limited,
        ids,
        now=current if now is None else now,
    )


def expected_decisions(data, scope, target):
    c = data[0]

    result = []

    for record_id, code, kind in c.execute(
        "SELECT id,code,kind FROM main.records ORDER BY id"
    ):
        if scope is PermissionScope.CATEGORY:
            result.append(kind == target)

        elif scope is PermissionScope.RECORD:
            result.append(str(record_id) == target)

        else:
            result.append(
                code == target
                or code.startswith(target + "-")
            )

    return tuple(result)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
def test_real_grant_revoke_renew(
    candidate, origin, scope, target
):
    c, admin, viewer, limited, now = candidate

    assert not any(decisions(candidate))

    expected = expected_decisions(
        candidate, scope, target
    )

    assert any(expected)

    first = grant_real(
        candidate, origin, scope, target
    )

    assert decisions(candidate) == expected

    original = load_permission_metadata(
        c, origin, first
    )

    assert original.granted_by == admin

    assert permission_status(
        original, now=now
    ) is PermissionStatus.ACTIVE

    before_duplicate = snapshot(c)

    with pytest.raises(PermissionLifecycleError):
        grant_real(
            candidate, origin, scope, target
        )

    assert snapshot(c) == before_duplicate

    event = revoke_real(
        candidate, origin, first
    )

    assert event.permission_id == first
    assert event.revoked_by == admin

    assert not any(decisions(candidate))

    assert build_navigation(
        c, limited, now=now
    ) == ()

    revoked = load_permission_metadata(
        c, origin, first
    )

    assert permission_status(
        revoked, now=now
    ) is PermissionStatus.REVOKED

    before_repeat = snapshot(c)

    with pytest.raises(ValueError):
        revoke_real(
            candidate, origin, first
        )

    assert snapshot(c) == before_repeat

    second = grant_real(
        candidate, origin, scope, target
    )

    assert second != first
    assert decisions(candidate) == expected

    assert load_permission_metadata(
        c, origin, first
    ) == revoked

    assert permission_status(
        load_permission_metadata(
            c, origin, second
        ),
        now=now,
    ) is PermissionStatus.ACTIVE


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
def test_expiration_boundary_and_renewal(
    candidate, origin, scope, target
):
    c, admin, viewer, limited, now = candidate

    expiration = now + timedelta(minutes=10)

    first = grant_real(
        candidate,
        origin,
        scope,
        target,
        expires_at=expiration,
    )

    expected = expected_decisions(
        candidate, scope, target
    )

    assert decisions(
        candidate,
        expiration - timedelta(microseconds=1),
    ) == expected

    assert not any(
        decisions(candidate, expiration)
    )

    assert permission_status(
        load_permission_metadata(c, origin, first),
        now=expiration,
    ) is PermissionStatus.EXPIRED

    second = grant_real(
        candidate,
        origin,
        scope,
        target,
        now=expiration,
    )

    assert second != first

    assert decisions(
        candidate, expiration
    ) == expected


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
@pytest.mark.parametrize("actor_type", (
    "viewer",
    "limited",
    "unknown",
    "demoted_admin",
    "disabled_admin",
))
def test_unauthorized_grant_and_revocation(
    candidate,
    origin,
    scope,
    target,
    actor_type,
):
    c, admin, viewer, limited, now = candidate

    permission_id = grant_real(
        candidate,
        origin,
        scope,
        target,
    )

    if actor_type == "viewer":
        actor = viewer

    elif actor_type == "limited":
        actor = limited

    elif actor_type == "unknown":
        actor = "ffffffff-ffff-4fff-8fff-ffffffffffff"

        assert c.execute(
            "SELECT 1 FROM main.users WHERE user_id=?",
            (actor,),
        ).fetchone() is None

    elif actor_type == "demoted_admin":
        actor = admin

        c.execute(
            "UPDATE main.users SET role='02' WHERE user_id=?",
            (admin,),
        )

    else:
        actor = admin

        c.execute(
            "UPDATE main.users SET digest='!disabled' "
            "WHERE user_id=?",
            (admin,),
        )

    before = snapshot(c)

    with pytest.raises(DepartmentAuthorizationError):
        grant_real(
            candidate,
            origin,
            scope,
            target,
            effect="DENY",
            actor=actor,
        )

    assert snapshot(c) == before

    with pytest.raises(DepartmentAuthorizationError):
        revoke_real(
            candidate,
            origin,
            permission_id,
            actor=actor,
        )

    assert snapshot(c) == before

    assert decisions(candidate) == expected_decisions(
        candidate, scope, target
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
def test_grant_rollback(
    candidate, origin, scope, target
):
    c = candidate[0]

    before = snapshot(c)

    c.execute("SAVEPOINT lifecycle_test")

    grant_real(
        candidate, origin, scope, target
    )

    assert any(decisions(candidate))

    c.execute(
        "ROLLBACK TO SAVEPOINT lifecycle_test"
    )

    c.execute(
        "RELEASE SAVEPOINT lifecycle_test"
    )

    assert snapshot(c) == before
    assert not any(decisions(candidate))


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
def test_revocation_rollback(
    candidate, origin, scope, target
):
    c = candidate[0]

    permission_id = grant_real(
        candidate, origin, scope, target
    )

    before = snapshot(c)
    expected = decisions(candidate)

    c.execute("SAVEPOINT lifecycle_test")

    revoke_real(
        candidate, origin, permission_id
    )

    assert not any(decisions(candidate))

    c.execute(
        "ROLLBACK TO SAVEPOINT lifecycle_test"
    )

    c.execute(
        "RELEASE SAVEPOINT lifecycle_test"
    )

    assert snapshot(c) == before
    assert decisions(candidate) == expected


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
def test_renewal_rollback(
    candidate, origin, scope, target
):
    c = candidate[0]

    permission_id = grant_real(
        candidate, origin, scope, target
    )

    revoke_real(
        candidate, origin, permission_id
    )

    before = snapshot(c)

    c.execute("SAVEPOINT lifecycle_test")

    renewed = grant_real(
        candidate, origin, scope, target
    )

    assert renewed != permission_id
    assert any(decisions(candidate))

    c.execute(
        "ROLLBACK TO SAVEPOINT lifecycle_test"
    )

    c.execute(
        "RELEASE SAVEPOINT lifecycle_test"
    )

    assert snapshot(c) == before
    assert not any(decisions(candidate))


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
@pytest.mark.parametrize("reason", (
    "",
    "   ",
    None,
    "x" * 2001,
))
def test_invalid_reason_is_atomic(
    candidate, origin, scope, target, reason
):
    c = candidate[0]

    before = snapshot(c)

    with pytest.raises(ValueError):
        grant_real(
            candidate,
            origin,
            scope,
            target,
            reason=reason,
        )

    assert snapshot(c) == before

    permission_id = grant_real(
        candidate, origin, scope, target
    )

    before = snapshot(c)

    with pytest.raises(ValueError):
        revoke_real(
            candidate,
            origin,
            permission_id,
            reason=reason,
        )

    assert snapshot(c) == before
    assert any(decisions(candidate))


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
def test_deny_revocation_and_renewal(
    candidate, origin, scope, target
):
    grant_real(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        PermissionScope.BRANCH,
        "ROOT",
    )

    baseline = decisions(candidate)

    denied = expected_decisions(
        candidate, scope, target
    )

    expected = tuple(
        allowed and not blocked
        for allowed, blocked in zip(
            baseline, denied
        )
    )

    first = grant_real(
        candidate,
        origin,
        scope,
        target,
        effect="DENY",
    )

    assert decisions(candidate) == expected

    revoke_real(candidate, origin, first)

    assert decisions(candidate) == baseline

    second = grant_real(
        candidate,
        origin,
        scope,
        target,
        effect="DENY",
    )

    assert second != first
    assert decisions(candidate) == expected
