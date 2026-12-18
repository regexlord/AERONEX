"""Session-bound candidate permission operation regression."""

import inspect

import pytest

from fastapi import HTTPException

from test_batch_authorization_v9 import (
    candidate,
    DEPARTMENT,
)

from backend.authentication.sessions import SessionManager

from backend.permissions import session_bound_permissions as service

from backend.permissions.model import (
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
    PermissionRule,
)

from backend.permissions.permission_lifecycle import (
    load_permission_metadata,
)

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)

from backend.database.transactions import read_transaction


ORIGINS = tuple(PermissionOrigin)

TARGETS = (
    (PermissionScope.CATEGORY, "document"),
    (PermissionScope.RECORD, "8"),
    (PermissionScope.BRANCH, "ROOT"),
)


@pytest.fixture
def session_case(candidate, monkeypatch):

    c, admin, viewer, limited, now = candidate

    c.commit()

    clock = [100.0]

    manager = SessionManager(
        idle_timeout=30,
        absolute_timeout=120,
        clock=lambda: clock[0],
    )

    monkeypatch.setattr(
        service,
        "session_manager",
        manager,
    )

    tokens = {
        "admin": manager.create(admin),
        "viewer": manager.create(viewer),
        "limited": manager.create(limited),
    }

    yield (
        c, admin, viewer, limited,
        manager, tokens, clock,
    )

    if c.in_transaction:
        c.rollback()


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


def grant(
    data,
    origin,
    scope,
    target,
    *,
    token=None,
    reason="Session-bound permission",
    effect="ALLOW",
):

    c, admin, viewer, limited, manager, tokens, clock = data

    subject = (
        limited
        if origin is PermissionOrigin.INDIVIDUAL
        else DEPARTMENT
    )

    rule = PermissionRule(
        scope,
        target,
        PermissionEffect(effect),
        origin,
    )

    result = service.grant_session_permission(
        c,
        tokens["admin"] if token is None else token,
        subject,
        rule,
        reason=reason,
    )

    return (
        result.permission_id
        if origin is PermissionOrigin.INDIVIDUAL
        else result
    )


def revoke(
    data,
    origin,
    permission_id,
    *,
    token=None,
):

    c, admin, viewer, limited, manager, tokens, clock = data

    return service.revoke_session_permission(
        c,
        tokens["admin"] if token is None else token,
        origin,
        permission_id,
        reason="Session-bound revocation",
    )


def decisions(data):

    c, admin, viewer, limited, manager, tokens, clock = data

    with read_transaction(c):

        ids = tuple(
            row[0]
            for row in c.execute(
                "SELECT id FROM main.records ORDER BY id"
            )
        )

        return authorize_records_v9(
            c, limited, ids
        )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
def test_committed_grant_and_revocation(
    session_case, origin, scope, target
):

    c, admin, *_ = session_case

    assert not any(decisions(session_case))

    permission_id = grant(
        session_case, origin, scope, target
    )

    assert not c.in_transaction

    with read_transaction(c):

        metadata = load_permission_metadata(
            c, origin, permission_id
        )

        assert metadata.granted_by == admin

    assert any(decisions(session_case))

    event = revoke(
        session_case, origin, permission_id
    )

    assert event.revoked_by == admin
    assert not c.in_transaction
    assert not any(decisions(session_case))


def invalid_token(data, mode):

    c, admin, viewer, limited, manager, tokens, clock = data

    if mode == "viewer":
        return tokens["viewer"]

    if mode == "limited":
        return tokens["limited"]

    if mode == "empty":
        return ""

    if mode == "malformed":
        return "invalid-token"

    if mode == "unknown":
        return manager.create(
            "ffffffff-ffff-4fff-8fff-ffffffffffff"
        )

    if mode == "revoked":
        manager.revoke(tokens["admin"])

    elif mode == "expired":
        clock[0] += 30

    elif mode == "demoted":

        c.execute(
            "UPDATE main.users SET role='02' "
            "WHERE user_id=?",
            (admin,),
        )

        c.commit()

    elif mode == "disabled":

        c.execute(
            "UPDATE main.users SET digest='!disabled' "
            "WHERE user_id=?",
            (admin,),
        )

        c.commit()

    else:
        raise AssertionError("Unknown test mode")

    return tokens["admin"]


INVALID_MODES = (
    "viewer",
    "limited",
    "empty",
    "malformed",
    "unknown",
    "revoked",
    "expired",
    "demoted",
    "disabled",
)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
@pytest.mark.parametrize("mode", INVALID_MODES)
def test_invalid_session_cannot_mutate(
    session_case, origin, scope, target, mode
):

    c = session_case[0]

    permission_id = grant(
        session_case, origin, scope, target
    )

    token = invalid_token(
        session_case, mode
    )

    before = snapshot(c)

    expected_status = (
        403
        if mode in ("viewer", "limited", "demoted")
        else 401
    )

    with pytest.raises(HTTPException) as error:

        grant(
            session_case,
            origin,
            scope,
            target,
            token=token,
            effect="DENY",
        )

    assert error.value.status_code == expected_status
    assert snapshot(c) == before
    assert not c.in_transaction

    with pytest.raises(HTTPException) as error:

        revoke(
            session_case,
            origin,
            permission_id,
            token=token,
        )

    assert error.value.status_code == expected_status
    assert snapshot(c) == before
    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
@pytest.mark.parametrize("mode", ("revoked", "expired"))
def test_session_loss_before_commit_rolls_back(
    session_case,
    monkeypatch,
    origin,
    scope,
    target,
    mode,
):

    c, admin, viewer, limited, manager, tokens, clock = session_case

    before = snapshot(c)

    original = service.grant_permission_by_identity

    def interrupted(*args, **kwargs):

        result = original(*args, **kwargs)

        if mode == "revoked":
            manager.revoke(tokens["admin"])
        else:
            clock[0] += 30

        return result

    monkeypatch.setattr(
        service,
        "grant_permission_by_identity",
        interrupted,
    )

    with pytest.raises(HTTPException) as error:

        grant(
            session_case,
            origin,
            scope,
            target,
        )

    assert error.value.status_code == 401
    assert snapshot(c) == before
    assert not c.in_transaction
    assert not any(decisions(session_case))


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
def test_revocation_failure_rolls_back(
    session_case,
    monkeypatch,
    origin,
    scope,
    target,
):

    c = session_case[0]

    permission_id = grant(
        session_case, origin, scope, target
    )

    before = snapshot(c)

    original = service.revoke_permission

    def interrupted(*args, **kwargs):

        original(*args, **kwargs)

        raise RuntimeError("Injected operation failure")

    monkeypatch.setattr(
        service,
        "revoke_permission",
        interrupted,
    )

    with pytest.raises(
        RuntimeError,
        match="Injected operation failure",
    ):

        revoke(
            session_case,
            origin,
            permission_id,
        )

    assert snapshot(c) == before
    assert not c.in_transaction
    assert any(decisions(session_case))


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
def test_existing_transaction_rejected(
    session_case, origin, scope, target
):

    c = session_case[0]

    before = snapshot(c)

    c.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            RuntimeError,
            match="Idle connection required",
        ):

            grant(
                session_case,
                origin,
                scope,
                target,
            )

        assert c.in_transaction
        assert snapshot(c) == before

    finally:

        c.rollback()


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
def test_invalid_reason_rolls_back(
    session_case, origin, scope, target
):

    c = session_case[0]

    before = snapshot(c)

    with pytest.raises(ValueError):

        grant(
            session_case,
            origin,
            scope,
            target,
            reason="   ",
        )

    assert snapshot(c) == before
    assert not c.in_transaction


def test_no_caller_supplied_actor_identity():

    for function in (
        service.grant_session_permission,
        service.revoke_session_permission,
    ):

        parameters = inspect.signature(
            function
        ).parameters

        assert "actor_id" not in parameters
        assert "actor" not in parameters
        assert "role" not in parameters
        assert "now" not in parameters
