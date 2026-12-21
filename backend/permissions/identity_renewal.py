'''Candidate identity-aware permission renewal.

Caller owns the write transaction.
Production authorization integration is separate.
'''

from datetime import datetime, timezone

from backend.permissions.model import (
    PermissionRule,
    PermissionOrigin,
    PermissionScope,
)
from backend.permissions.departments import (
    normalize_utc,
    validate_identity,
)
from backend.permissions.department_repository import (
    require_admin_identity,
    require_write_context,
)
from backend.permissions.branch_identity import (
    resolve_branch_identity,
    branch_identity_state,
)
from backend.permissions.branch_binding import (
    binding_table,
    load_branch_binding,
)
from backend.permissions.permission_lifecycle import (
    table_names,
    load_permission_metadata,
    PermissionLifecycleError,
)
from backend.permissions.permission_metadata import (
    PermissionStatus,
    permission_status,
)
from backend.permissions.permission_renewal import (
    grant_permission_with_renewal,
)
from backend.permissions.individual_permission_repository import (
    grant_individual_permission,
)
from backend.permissions.department_permission_repository import (
    grant_department_permission,
)


IDENTITY_RENEWAL_VERSION = "1.0.0"


def require_binding_schema(connection):
    require_write_context(connection)

    for origin in PermissionOrigin:
        table = binding_table(origin)

        row = connection.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type='table' AND name=?",
            (table,),
        ).fetchone()

        if row is None:
            raise PermissionLifecycleError(
                "Branch binding schema is missing"
            )


def grant_permission_by_identity(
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
    require_admin_identity(connection, actor_id)
    validate_identity(subject_id)
    require_binding_schema(connection)

    if type(rule) is not PermissionRule:
        raise ValueError("Invalid permission rule")

    current = normalize_utc(
        datetime.now(timezone.utc)
        if now is None else now
    )

    if rule.scope is not PermissionScope.BRANCH:
        return grant_permission_with_renewal(
            connection,
            actor_id,
            subject_id,
            rule,
            reason=reason,
            description=description,
            expires_at=expires_at,
            now=current,
        )

    target_identity = resolve_branch_identity(
        connection, rule.target
    )

    parent, _ = table_names(rule.origin)

    subject = (
        "user_id"
        if rule.origin is PermissionOrigin.INDIVIDUAL
        else "department_id"
    )

    rows = connection.execute(f'''
        SELECT id,effect FROM {parent}
        WHERE {subject}=?
          AND scope='branch'
          AND target=?
        ORDER BY id
    ''', (subject_id, rule.target)).fetchall()

    for permission_id, effect in rows:
        metadata = load_permission_metadata(
            connection, rule.origin, permission_id
        )

        identity = load_branch_binding(
            connection, rule.origin, permission_id
        )

        state = branch_identity_state(
            connection, identity
        )

        if state == "RETIRED":
            continue

        if identity != target_identity:
            raise PermissionLifecycleError(
                "Branch identity conflict"
            )

        if effect != rule.effect.value:
            continue

        status = permission_status(
            metadata, now=current
        )

        if status not in (
            PermissionStatus.EXPIRED,
            PermissionStatus.REVOKED,
        ):
            raise PermissionLifecycleError(
                "Active or pending identical permission"
            )

    grant = (
        grant_individual_permission
        if rule.origin is PermissionOrigin.INDIVIDUAL
        else grant_department_permission
    )

    # A failed post-insert verification must not leave
    # a partially accepted permission in the transaction.
    connection.execute(
        "SAVEPOINT identity_permission_grant"
    )

    try:
        result = grant(
            connection,
            actor_id,
            subject_id,
            rule,
            reason=reason,
            description=description,
            expires_at=expires_at,
            now=current,
        )

        permission_id = (
            result.permission_id
            if rule.origin is PermissionOrigin.INDIVIDUAL
            else result
        )

        bound = load_branch_binding(
            connection, rule.origin, permission_id
        )

        if bound != target_identity:
            raise PermissionLifecycleError(
                "New permission binding mismatch"
            )

        connection.execute(
            "RELEASE SAVEPOINT identity_permission_grant"
        )

        return result

    except BaseException:
        connection.execute(
            "ROLLBACK TO SAVEPOINT identity_permission_grant"
        )
        connection.execute(
            "RELEASE SAVEPOINT identity_permission_grant"
        )
        raise
