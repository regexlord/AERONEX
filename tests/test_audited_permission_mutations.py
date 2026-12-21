"""Atomic permission mutation and mandatory audit tests."""

import json

import pytest

from backend.permissions import audited_mutations as engine

from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)

from backend.audit.permission_audit import (
    PermissionAuditError,
)

from test_permission_audit_writer import environment


def tables(origin):

    if origin is PermissionOrigin.INDIVIDUAL:
        return (
            "individual_permissions_v2",
            "individual_permission_revocations",
        )

    return (
        "department_permissions",
        "department_permission_revocations",
    )


def counts(c, origin):

    parent, revocations = tables(origin)

    return tuple(
        c.execute(
            f"SELECT COUNT(*) FROM main.{table}"
        ).fetchone()[0]
        for table in (
            parent,
            revocations,
            "audit_logs",
        )
    )


def grant(env, origin, effect):

    c, admin, limited, department = env

    subject = (
        limited
        if origin is PermissionOrigin.INDIVIDUAL
        else department
    )

    result = engine.grant_audited_permission(
        c,
        admin,
        subject,
        PermissionRule(
            scope=PermissionScope.CATEGORY,
            target="document",
            effect=effect,
            origin=origin,
        ),
        reason="PRIVATE_REASON_SENTINEL",
        description="PRIVATE_DESCRIPTION_SENTINEL",
    )

    return (
        result.permission_id
        if origin is PermissionOrigin.INDIVIDUAL
        else result
    )


def revoke(env, origin, permission_id):

    c, admin, _, _ = env

    return engine.revoke_audited_permission(
        c,
        admin,
        origin,
        permission_id,
        reason="PRIVATE_REVOCATION_SENTINEL",
    )


def events(c, origin, permission_id):

    return c.execute(
        """
        SELECT user_id,action,old_value,
               new_value,result,details
        FROM main.audit_logs
        WHERE module='permissions'
        AND target_type=?
        AND target_id=?
        ORDER BY rowid
        """,
        (
            origin.value + "_permission",
            str(permission_id),
        ),
    ).fetchall()


@pytest.mark.parametrize(
    "origin", list(PermissionOrigin)
)
@pytest.mark.parametrize(
    "effect", list(PermissionEffect)
)
def test_complete_lifecycle(
    environment, origin, effect
):

    c, admin, _, _ = environment

    before = counts(c, origin)

    permission_id = grant(
        environment, origin, effect
    )

    assert counts(c, origin) == (
        before[0] + 1,
        before[1],
        before[2] + 1,
    )

    revoke(
        environment, origin, permission_id
    )

    assert counts(c, origin) == (
        before[0] + 1,
        before[1] + 1,
        before[2] + 2,
    )

    rows = events(
        c, origin, permission_id
    )

    assert len(rows) == 2

    assert rows[0][0] == admin
    assert rows[1][0] == admin

    assert rows[0][1] == "PERMISSION_GRANTED"
    assert rows[1][1] == "PERMISSION_REVOKED"

    assert rows[0][2] is None

    assert json.loads(rows[0][3]) == json.loads(
        rows[1][2]
    )

    assert json.loads(rows[1][3])[
        "revoked_by"
    ] == admin

    assert json.loads(rows[0][3])[
        "effect"
    ] == effect.value

    assert all(
        row[4] == "success"
        for row in rows
    )

    assert "PRIVATE_" not in str(
        [tuple(row) for row in rows]
    )


@pytest.mark.parametrize(
    "origin", list(PermissionOrigin)
)
@pytest.mark.parametrize(
    "effect", list(PermissionEffect)
)
@pytest.mark.parametrize(
    "operation", ["grant", "revoke"]
)
@pytest.mark.parametrize(
    "failure", [
        "exception",
        "missing_event",
        "after_insert",
        "database_trigger",
    ]
)
def test_atomic_audit_failure(
    environment,
    origin,
    effect,
    operation,
    failure,
    monkeypatch,
):

    c, _, _, _ = environment

    permission_id = None

    if operation == "revoke":
        permission_id = grant(
            environment, origin, effect
        )

    before = counts(c, origin)

    original = engine.write_permission_audit

    def injected(*args, **kwargs):

        if failure == "exception":
            raise PermissionAuditError(
                "Injected failure"
            )

        if failure == "missing_event":
            return "missing-event"

        if failure == "after_insert":
            original(*args, **kwargs)
            raise PermissionAuditError(
                "Injected post-insert failure"
            )

        return original(*args, **kwargs)

    if failure == "database_trigger":

        c.execute(
            """
            CREATE TRIGGER test_reject_audit
            BEFORE INSERT ON audit_logs
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Injected audit failure'
                );
            END
            """
        )

    else:

        monkeypatch.setattr(
            engine,
            "write_permission_audit",
            injected,
        )

    with pytest.raises(Exception):

        if operation == "grant":

            grant(
                environment,
                origin,
                effect,
            )

        else:

            revoke(
                environment,
                origin,
                permission_id,
            )

    assert c.in_transaction

    assert counts(c, origin) == before

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize(
    "origin", list(PermissionOrigin)
)
@pytest.mark.parametrize(
    "effect", list(PermissionEffect)
)
def test_renewal_audit(
    environment, origin, effect
):

    c, _, _, _ = environment

    first = grant(
        environment, origin, effect
    )

    revoke(
        environment, origin, first
    )

    second = grant(
        environment, origin, effect
    )

    assert second != first

    assert len(
        events(c, origin, first)
    ) == 2

    assert len(
        events(c, origin, second)
    ) == 1


@pytest.mark.parametrize(
    "origin", list(PermissionOrigin)
)
def test_duplicate_grant_no_audit(
    environment, origin
):

    c, _, _, _ = environment

    grant(
        environment,
        origin,
        PermissionEffect.ALLOW,
    )

    before = counts(c, origin)

    with pytest.raises(Exception):

        grant(
            environment,
            origin,
            PermissionEffect.ALLOW,
        )

    assert counts(c, origin) == before


@pytest.mark.parametrize(
    "origin", list(PermissionOrigin)
)
def test_duplicate_revocation_no_audit(
    environment, origin
):

    c, _, _, _ = environment

    permission_id = grant(
        environment,
        origin,
        PermissionEffect.ALLOW,
    )

    revoke(
        environment,
        origin,
        permission_id,
    )

    before = counts(c, origin)

    with pytest.raises(Exception):

        revoke(
            environment,
            origin,
            permission_id,
        )

    assert counts(c, origin) == before


@pytest.mark.parametrize(
    "origin", list(PermissionOrigin)
)
def test_outer_rollback(
    environment, origin
):

    c, _, _, _ = environment

    before = counts(c, origin)

    c.execute(
        "SAVEPOINT test_outer"
    )

    permission_id = grant(
        environment,
        origin,
        PermissionEffect.ALLOW,
    )

    revoke(
        environment,
        origin,
        permission_id,
    )

    c.execute(
        "ROLLBACK TO test_outer"
    )

    c.execute(
        "RELEASE test_outer"
    )

    assert counts(c, origin) == before


def test_adapter_bindings():

    from backend.permissions import (
        http_permission_adapters as http,
        session_bound_permissions as session,
    )

    for module in (http, session):

        assert (
            module.grant_permission_by_identity
            is engine.grant_audited_permission
        )

        assert (
            module.revoke_permission
            is engine.revoke_audited_permission
        )
