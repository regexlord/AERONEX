"""Candidate database-backed permission rule loader.

Requires a caller-owned transaction and authenticated identity.
Not connected to production routes.
Legacy individual permissions are interpreted as ALLOW.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)
from backend.permissions.departments import (
    validate_identity,
    normalize_utc,
)
from backend.permissions.department_association import (
    get_effective_department_id,
)
from backend.permissions.department_permission_repository import (
    list_department_permissions,
)
from backend.permissions.roles import (
    is_valid_role,
    requires_record_permission,
)

RULE_LOADER_VERSION = "1.0.0"


class PermissionLoadingError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class LoadedPermissionRules:
    user_id: str
    role: str
    department_id: str | None
    individual_rules: tuple
    department_rules: tuple
    evaluated_at: datetime


def parse_permission_timestamp(value):
    if type(value) is not str:
        raise ValueError("Invalid permission timestamp")

    return normalize_utc(datetime.fromisoformat(value))


def permission_is_active(
    created_at,
    expires_at,
    *,
    now,
):
    current = normalize_utc(now)
    created = parse_permission_timestamp(created_at)

    expiration = (
        None if expires_at is None
        else parse_permission_timestamp(expires_at)
    )

    if expiration is not None and expiration <= created:
        raise ValueError("Invalid permission lifetime")

    return (
        created <= current
        and (
            expiration is None
            or current < expiration
        )
    )


def require_read_context(connection):
    if not connection.in_transaction:
        raise PermissionLoadingError(
            "Active transaction required"
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise PermissionLoadingError(
            "Foreign keys required"
        )


def load_individual_rules(connection, user_id):
    require_read_context(connection)
    validate_identity(user_id)

    rows = connection.execute(
        "SELECT scope,target FROM user_permissions "
        "WHERE user_id=? ORDER BY scope,target",
        (user_id,),
    ).fetchall()

    return tuple(
        PermissionRule(
            PermissionScope(row[0]),
            row[1],
            PermissionEffect.ALLOW,
            PermissionOrigin.INDIVIDUAL,
        )
        for row in rows
    )


def load_department_rules(
    connection,
    department_id,
    *,
    now,
):
    require_read_context(connection)
    current = normalize_utc(now)

    if department_id is None:
        return ()

    rules = []

    for row in list_department_permissions(
        connection, department_id
    ):
        if row[1] != department_id:
            raise PermissionLoadingError(
                "Department identity mismatch"
            )

        rule = PermissionRule(
            PermissionScope(row[2]),
            row[3],
            PermissionEffect(row[4]),
            PermissionOrigin.DEPARTMENT,
        )

        if permission_is_active(
            row[8], row[9], now=current
        ):
            rules.append(rule)

    return tuple(rules)


def load_effective_permission_rules(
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

        user = connection.execute(
            "SELECT user_id,role,digest "
            "FROM users WHERE user_id=?",
            (user_id,),
        ).fetchone()

        if (
            user is None
            or user[2] == "!disabled"
            or not is_valid_role(user[1])
        ):
            raise PermissionLoadingError(
                "Active valid user required"
            )

        role = user[1]

        if not requires_record_permission(role):
            return LoadedPermissionRules(
                user_id, role, None, (), (), current
            )

        department_id = get_effective_department_id(
            connection, user_id
        )

        individual = load_individual_rules(
            connection, user_id
        )

        department = load_department_rules(
            connection,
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
            "Permission loading failed"
        ) from exc
