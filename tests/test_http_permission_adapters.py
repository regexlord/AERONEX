"""Real permission lifecycle and central transaction integration."""

from datetime import datetime, timedelta, timezone

import pytest

from fastapi import HTTPException

from backend.permissions import http_permission_adapters as adapters
from backend.permissions.model import PermissionOrigin

from backend.permissions.department_repository import (
    insert_department,
)

from backend.permissions.department_association import (
    assign_user_department,
)

from backend.database.transactions import write_transaction
from backend.documents import http_resource_adapters as documents

from test_http_resource_adapters import (
    data,
    dispatch,
    request_for,
)

ORIGINS = tuple(PermissionOrigin)


@pytest.fixture
def permission_data(data, dispatch, monkeypatch):
    c, admin, limited = data

    monkeypatch.setattr(
        adapters,
        "execute_http_policy",
        documents.execute_http_policy,
    )

    with write_transaction(c):

        # Verified repository contract.
        department = insert_department(
            c,
            admin,
            "Engineering",
        )

        assign_user_department(
            c,
            admin,
            limited,
            department.department_id,
        )

        row = c.execute(
            "SELECT department_id FROM users WHERE user_id=?",
            (limited,),
        ).fetchone()

        assert row[0] == department.department_id

    assert not c.in_transaction

    return (
        c,
        admin,
        limited,
        department.department_id,
        dispatch,
    )


def grant(
    environment,
    origin,
    effect,
    scope="record",
    target="2",
    actor_id=None,
    **kwargs,
):
    c, admin, limited, department, dispatch = environment

    subject = (
        limited
        if origin is PermissionOrigin.INDIVIDUAL
        else department
    )

    request = request_for(
        dispatch,
        admin if actor_id is None else actor_id,
        "POST",
    )

    values = {
        "cookie_name": "session",
        "subject_id": subject,
        "scope": scope,
        "target": target,
        "effect": effect,
        "origin": origin.value,
        "reason": "Verified engineering requirement",
    }

    values.update(kwargs)

    return adapters.grant_http_permission(
        request, c, **values
    )


def revoke(
    environment,
    origin,
    permission_id,
    actor_id=None,
    reason="Access no longer required",
):
    c, admin, limited, department, dispatch = environment

    request = request_for(
        dispatch,
        admin if actor_id is None else actor_id,
        "DELETE",
    )

    return adapters.revoke_http_permission(
        request,
        c,
        cookie_name="session",
        origin=origin.value,
        permission_id=permission_id,
        reason=reason,
    )


def search(environment):
    c, admin, limited, department, dispatch = environment

    return documents.search_http_records(
        request_for(dispatch, limited, "GET"),
        c,
        cookie_name="session",
    )


def parent_table(origin):
    return (
        "individual_permissions_v2"
        if origin is PermissionOrigin.INDIVIDUAL
        else "department_permissions"
    )


def revocation_table(origin):
    return (
        "individual_permission_revocations"
        if origin is PermissionOrigin.INDIVIDUAL
        else "department_permission_revocations"
    )


def rows(c, table):
    return tuple(
        tuple(row)
        for row in c.execute(
            f"SELECT * FROM {table} ORDER BY 1"
        )
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
@pytest.mark.parametrize(
    "scope,target",
    [
        ("record", "2"),
        ("branch", "ROOT"),
        ("category", "document"),
    ],
)
def test_real_permission_grant(
    permission_data, origin, effect, scope, target
):
    c, admin, limited, department, dispatch = permission_data

    result = grant(
        permission_data, origin, effect, scope, target
    )

    permission_id = result["permission_id"]

    assert type(permission_id) is int
    assert permission_id > 0

    assert result == {
        "permission_id": permission_id,
        "origin": origin.value,
        "effect": effect,
        "scope": scope,
    }

    row = c.execute(
        "SELECT scope,target,effect,granted_by,reason "
        f"FROM {parent_table(origin)} WHERE id=?",
        (permission_id,),
    ).fetchone()

    assert tuple(row) == (
        scope,
        target,
        effect,
        admin,
        "Verified engineering requirement",
    )

    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
def test_real_revocation_history(
    permission_data, origin, effect
):
    c, admin, limited, department, dispatch = permission_data

    result = grant(permission_data, origin, effect)
    permission_id = result["permission_id"]

    original = rows(c, parent_table(origin))

    revoked = revoke(
        permission_data, origin, permission_id
    )

    assert revoked == {
        "permission_id": permission_id,
        "origin": origin.value,
        "revoked": True,
    }

    assert rows(c, parent_table(origin)) == original

    row = c.execute(
        "SELECT revoked_by,reason "
        f"FROM {revocation_table(origin)} "
        "WHERE permission_id=?",
        (permission_id,),
    ).fetchone()

    assert tuple(row) == (
        admin, "Access no longer required"
    )

    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
def test_permission_visible_next_request(
    permission_data, origin
):
    assert search(permission_data)["search"]["total"] == 0

    result = grant(permission_data, origin, "ALLOW")

    visible = search(permission_data)

    assert visible["search"]["total"] == 1

    assert [
        item["record_id"]
        for item in visible["search"]["items"]
    ] == [2]

    assert visible["navigation"]

    revoke(
        permission_data,
        origin,
        result["permission_id"],
    )

    hidden = search(permission_data)

    assert hidden["search"]["total"] == 0
    assert not hidden["navigation"]


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
def test_deny_overrides_allow(
    permission_data, allow_origin, deny_origin
):
    grant(permission_data, allow_origin, "ALLOW")

    assert search(permission_data)["search"]["total"] == 1

    denied = grant(
        permission_data, deny_origin, "DENY"
    )

    assert search(permission_data)["search"]["total"] == 0

    revoke(
        permission_data,
        deny_origin,
        denied["permission_id"],
    )

    assert search(permission_data)["search"]["total"] == 1


@pytest.mark.parametrize("origin", ORIGINS)
def test_non_admin_cannot_grant(permission_data, origin):
    c, admin, limited, department, dispatch = permission_data

    before = rows(c, parent_table(origin))

    with pytest.raises(HTTPException) as error:
        grant(
            permission_data,
            origin,
            "ALLOW",
            actor_id=limited,
        )

    assert error.value.status_code == 403
    assert rows(c, parent_table(origin)) == before
    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
def test_non_admin_cannot_revoke(permission_data, origin):
    c, admin, limited, department, dispatch = permission_data

    result = grant(permission_data, origin, "ALLOW")

    with pytest.raises(HTTPException) as error:
        revoke(
            permission_data,
            origin,
            result["permission_id"],
            actor_id=limited,
        )

    assert error.value.status_code == 403
    assert not rows(c, revocation_table(origin))
    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("reason", ["", "   ", None, "\x00"])
def test_invalid_grant_reason(
    permission_data, origin, reason
):
    c, admin, limited, department, dispatch = permission_data

    with pytest.raises(HTTPException) as error:
        grant(
            permission_data,
            origin,
            "ALLOW",
            reason=reason,
        )

    assert error.value.status_code == 400
    assert not rows(c, parent_table(origin))
    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("reason", ["", "   ", None, "\x00"])
def test_invalid_revocation_reason(
    permission_data, origin, reason
):
    c, admin, limited, department, dispatch = permission_data

    result = grant(permission_data, origin, "ALLOW")

    with pytest.raises(HTTPException) as error:
        revoke(
            permission_data,
            origin,
            result["permission_id"],
            reason=reason,
        )

    assert error.value.status_code == 400
    assert not rows(c, revocation_table(origin))
    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
def test_expiration_metadata(permission_data, origin):
    c, admin, limited, department, dispatch = permission_data

    expiry = datetime.now(timezone.utc) + timedelta(days=1)

    result = grant(
        permission_data,
        origin,
        "ALLOW",
        expires_at=expiry,
    )

    row = c.execute(
        f"SELECT expires_at FROM {parent_table(origin)} "
        "WHERE id=?",
        (result["permission_id"],),
    ).fetchone()

    assert datetime.fromisoformat(row[0]) == expiry
    assert search(permission_data)["search"]["total"] == 1


@pytest.mark.parametrize("origin", ORIGINS)
def test_past_expiration_rejected(permission_data, origin):
    c, admin, limited, department, dispatch = permission_data

    expiry = datetime.now(timezone.utc) - timedelta(days=1)

    with pytest.raises(HTTPException) as error:
        grant(
            permission_data,
            origin,
            "ALLOW",
            expires_at=expiry,
        )

    assert error.value.status_code == 503
    assert not rows(c, parent_table(origin))
    assert not c.in_transaction


def test_origin_identity_isolation(permission_data):
    c, admin, limited, department, dispatch = permission_data

    individual = grant(
        permission_data,
        PermissionOrigin.INDIVIDUAL,
        "ALLOW",
    )

    departmental = grant(
        permission_data,
        PermissionOrigin.DEPARTMENT,
        "ALLOW",
    )

    assert (
        individual["permission_id"]
        == departmental["permission_id"]
    )

    revoke(
        permission_data,
        PermissionOrigin.INDIVIDUAL,
        individual["permission_id"],
    )

    assert len(rows(
        c, "individual_permission_revocations"
    )) == 1

    assert not rows(
        c, "department_permission_revocations"
    )

    assert search(permission_data)["search"]["total"] == 1

    revoke(
        permission_data,
        PermissionOrigin.DEPARTMENT,
        departmental["permission_id"],
    )

    assert search(permission_data)["search"]["total"] == 0


@pytest.mark.parametrize("origin", ORIGINS)
def test_duplicate_active_grant_rejected(
    permission_data, origin
):
    c, admin, limited, department, dispatch = permission_data

    grant(permission_data, origin, "ALLOW")

    before = rows(c, parent_table(origin))

    with pytest.raises(HTTPException) as error:
        grant(permission_data, origin, "ALLOW")

    assert error.value.status_code == 503
    assert len(before) == 1
    assert rows(c, parent_table(origin)) == before
    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
def test_renewal_after_revocation(permission_data, origin):
    first = grant(permission_data, origin, "ALLOW")

    revoke(
        permission_data, origin, first["permission_id"]
    )

    second = grant(permission_data, origin, "ALLOW")

    assert second["permission_id"] > first["permission_id"]

    assert search(permission_data)["search"]["total"] == 1


@pytest.mark.parametrize("origin", ORIGINS)
def test_grant_failure_rolls_back(
    permission_data, origin, monkeypatch
):
    c, admin, limited, department, dispatch = permission_data

    original = adapters.grant_permission_by_identity

    def fail_after_insert(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("PRIVATE INTERNAL DETAIL")

    monkeypatch.setattr(
        adapters,
        "grant_permission_by_identity",
        fail_after_insert,
    )

    with pytest.raises(HTTPException) as error:
        grant(permission_data, origin, "ALLOW")

    assert error.value.status_code == 503
    assert error.value.detail == "Operation unavailable"
    assert not rows(c, parent_table(origin))
    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
def test_revocation_failure_rolls_back(
    permission_data, origin, monkeypatch
):
    c, admin, limited, department, dispatch = permission_data

    result = grant(permission_data, origin, "ALLOW")

    original = adapters.revoke_permission

    def fail_after_insert(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("PRIVATE INTERNAL DETAIL")

    monkeypatch.setattr(
        adapters,
        "revoke_permission",
        fail_after_insert,
    )

    with pytest.raises(HTTPException) as error:
        revoke(
            permission_data,
            origin,
            result["permission_id"],
        )

    assert error.value.status_code == 503
    assert error.value.detail == "Operation unavailable"

    assert not rows(c, revocation_table(origin))
    assert search(permission_data)["search"]["total"] == 1
    assert not c.in_transaction
