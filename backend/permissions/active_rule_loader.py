'''Candidate lifecycle-aware permission loader.

Requires a fully installed candidate V2 schema.
Never falls back to legacy individual permissions.
Caller owns authentication and database transaction.
Not connected to production routes.
'''

from datetime import datetime, timezone

from backend.permissions.model import (
    PermissionRule,
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
)
from backend.permissions.departments import (
    validate_identity,
    normalize_utc,
)
from backend.permissions.department_association import (
    get_effective_department_id,
)
from backend.permissions.individual_permission_repository import (
    validate_rule_target,
)
from backend.permissions.permission_lifecycle import (
    table_names,
    load_permission_metadata,
    validate_permission_id,
)
from backend.permissions.permission_metadata import (
    PermissionStatus,
    permission_status,
)
from backend.permissions.roles import (
    is_valid_role,
    requires_record_permission,
)
from backend.permissions.rule_loader import (
    require_read_context,
    LoadedPermissionRules,
    PermissionLoadingError,
)

ACTIVE_RULE_LOADER_VERSION = "2.0.0"


def require_lifecycle_schema(connection):
    require_read_context(connection)

    required = {
        name
        for origin in PermissionOrigin
        for name in table_names(origin)
    }

    rows = connection.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type='table'"
    ).fetchall()

    available = {row[0] for row in rows}

    if not required.issubset(available):
        raise PermissionLoadingError(
            "Incomplete V2 permission schema"
        )


def load_active_subject_rules(
    connection,
    origin,
    subject_id,
    *,
    now,
):
    require_read_context(connection)

    try:
        validate_identity(subject_id)
        current = normalize_utc(now)

        parent, revocations = table_names(origin)

        subject = (
            "user_id"
            if origin is PermissionOrigin.INDIVIDUAL
            else "department_id"
        )

        rows = connection.execute(f'''
            SELECT id,{subject},scope,target,effect
            FROM {parent}
            WHERE {subject}=?
            ORDER BY id
        ''',(subject_id,)).fetchall()

        active = []
        active_keys = set()

        for row in rows:
            validate_permission_id(row[0])

            if row[1]!=subject_id:
                raise ValueError("Subject identity mismatch")

            rule = PermissionRule(
                PermissionScope(row[2]),
                row[3],
                PermissionEffect(row[4]),
                origin,
            )

            # Apply identical target format validation
            # to both permission origins.

            validate_rule_target(
                PermissionRule(
                    rule.scope,
                    rule.target,
                    rule.effect,
                    PermissionOrigin.INDIVIDUAL,
                )
            )

            # Parse metadata even for inactive grants.
            # Invalid DENY rules must never be skipped.

            metadata = load_permission_metadata(
                connection,origin,row[0]
            )

            status = permission_status(
                metadata,now=current
            )

            if status is PermissionStatus.ACTIVE:
                key = (
                    rule.scope,
                    rule.target,
                    rule.effect,
                )

                if key in active_keys:
                    raise ValueError(
                        "Duplicate active permission"
                    )

                active_keys.add(key)
                active.append(rule)

        return tuple(active)

    except Exception as exc:
        raise PermissionLoadingError(
            "V2 subject permission loading failed"
        ) from exc


def load_effective_permission_rules_v2(
    connection,
    user_id,
    *,
    now=None,
):
    require_read_context(connection)

    try:
        validate_identity(user_id)

        current = normalize_utc(
            datetime.now(timezone.utc)
            if now is None else now
        )

        require_lifecycle_schema(connection)

        user = connection.execute(
            "SELECT user_id,role,digest "
            "FROM users WHERE user_id=?",
            (user_id,),
        ).fetchone()

        if (
            user is None
            or user[0]!=user_id
            or user[2]=="!disabled"
            or not is_valid_role(user[1])
        ):
            raise PermissionLoadingError(
                "Active valid user required"
            )

        role = user[1]

        if not requires_record_permission(role):
            return LoadedPermissionRules(
                user_id,role,None,(),(),current
            )

        department_id = get_effective_department_id(
            connection,user_id
        )

        individual = load_active_subject_rules(
            connection,
            PermissionOrigin.INDIVIDUAL,
            user_id,
            now=current,
        )

        department = ()

        if department_id is not None:
            department = load_active_subject_rules(
                connection,
                PermissionOrigin.DEPARTMENT,
                department_id,
                now=current,
            )

        return LoadedPermissionRules(
            user_id,
            role,
            department_id,
            individual,
            department,
            current,
        )

    except PermissionLoadingError:
        raise

    except Exception as exc:
        raise PermissionLoadingError(
            "V2 permission loading failed"
        ) from exc
