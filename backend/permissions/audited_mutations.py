"""Atomic permission mutations with mandatory audit events."""

from contextlib import contextmanager

from backend.audit.permission_audit import (
    write_permission_audit,
    PermissionAuditError,
)

from backend.permissions.department_repository import (
    require_write_context,
    require_admin_identity,
)

from backend.permissions.batch_authorization_v9 import (
    require_context,
)

from backend.permissions.identity_renewal import (
    grant_permission_by_identity,
)

from backend.permissions.permission_lifecycle import (
    revoke_permission,
    validate_permission_id,
)

from backend.permissions.model import (
    PermissionRule,
    PermissionOrigin,
)


AUDITED_MUTATION_VERSION = "1.0.0"


@contextmanager
def mutation_boundary(connection, actor_id):

    require_write_context(connection)
    require_context(connection)

    connection.execute(
        "SAVEPOINT audited_permission_mutation"
    )

    try:

        connection.execute(
            "UPDATE main.users SET name=name WHERE 0"
        )

        require_admin_identity(
            connection,
            actor_id,
        )

        yield

        connection.execute(
            "RELEASE audited_permission_mutation"
        )

    except BaseException:

        connection.execute(
            "ROLLBACK TO audited_permission_mutation"
        )

        connection.execute(
            "RELEASE audited_permission_mutation"
        )

        raise


def require_audit_event(
    connection,
    event_id,
    actor_id,
    origin,
    permission_id,
    action,
):

    rows = connection.execute(
        """
        SELECT user_id,module,action,
               target_type,target_id,result
        FROM main.audit_logs
        WHERE event_id=?
        """,
        (event_id,),
    ).fetchall()

    expected = (
        actor_id,
        "permissions",
        action,
        origin.value + "_permission",
        str(permission_id),
        "success",
    )

    if (
        len(rows) != 1
        or tuple(rows[0]) != expected
    ):
        raise PermissionAuditError(
            "Mandatory audit event unavailable"
        )


def grant_audited_permission(
    connection,
    actor_id,
    subject_id,
    rule,
    *,
    reason,
    description="",
    expires_at=None,
    now=None,
):

    if type(rule) is not PermissionRule:
        raise ValueError("Invalid permission rule")

    with mutation_boundary(
        connection,
        actor_id,
    ):

        result = grant_permission_by_identity(
            connection,
            actor_id,
            subject_id,
            rule,
            reason=reason,
            description=description,
            expires_at=expires_at,
            now=now,
        )

        permission_id = (
            result.permission_id
            if rule.origin is PermissionOrigin.INDIVIDUAL
            else result
        )

        validate_permission_id(permission_id)

        event_id = write_permission_audit(
            connection,
            actor_id,
            origin=rule.origin,
            permission_id=permission_id,
            action="PERMISSION_GRANTED",
        )

        require_audit_event(
            connection,
            event_id,
            actor_id,
            rule.origin,
            permission_id,
            "PERMISSION_GRANTED",
        )

    return result


def revoke_audited_permission(
    connection,
    actor_id,
    origin,
    permission_id,
    *,
    reason,
    now=None,
):

    if type(origin) is not PermissionOrigin:
        raise ValueError("Invalid permission origin")

    validate_permission_id(permission_id)

    with mutation_boundary(
        connection,
        actor_id,
    ):

        result = revoke_permission(
            connection,
            actor_id,
            origin,
            permission_id,
            reason=reason,
            now=now,
        )

        if (
            result.permission_id != permission_id
            or result.origin is not origin
            or result.revoked_by != actor_id
        ):
            raise PermissionAuditError(
                "Revocation identity mismatch"
            )

        event_id = write_permission_audit(
            connection,
            actor_id,
            origin=origin,
            permission_id=permission_id,
            action="PERMISSION_REVOKED",
        )

        require_audit_event(
            connection,
            event_id,
            actor_id,
            origin,
            permission_id,
            "PERMISSION_REVOKED",
        )

    return result
