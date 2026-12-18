"""Candidate permission history HTTP projection.

Lifecycle status is not an effective access decision.
No legacy permission fallback is permitted.
"""

from datetime import datetime, timezone
import unicodedata

from fastapi import HTTPException

from backend.permissions.api_policy import ResourceGuard
from backend.permissions.http_policy_enforcement import execute_http_policy
from backend.permissions.batch_authorization_v9 import require_context
from backend.permissions.departments import validate_identity
from backend.permissions.department_repository import get_department
from backend.permissions.department_association import (
    get_user_department_id,
    get_effective_department_id,
)
from backend.permissions.model import (
    PermissionRule,
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
)
from backend.permissions.permission_lifecycle import (
    load_permission_metadata,
    validate_permission_id,
)
from backend.permissions.permission_metadata import permission_status
from backend.permissions.individual_permission_repository import (
    list_individual_permissions,
    validate_rule_target,
)
from backend.permissions.department_permission_repository import (
    list_department_permissions,
)
from backend.permissions.branch_binding import load_branch_binding
from backend.permissions.branch_identity import branch_identity_state
from backend.permissions.record_identity import record_identity_state
from backend.permissions.roles import is_admin, is_valid_role

PERMISSION_LIST_ADAPTER_VERSION = "1.0.0"


def validate_username(username):
    if (
        type(username) is not str
        or not username
        or len(username) > 256
        or username != username.strip()
        or any(
            unicodedata.category(ch).startswith("C")
            for ch in username
        )
    ):
        raise HTTPException(400, "Invalid permission subject")

    return username


def require_permission_read_context(connection, actor):
    require_context(connection)

    identity = validate_identity(actor["user_id"])

    rows = connection.execute(
        "SELECT role,digest FROM main.users WHERE user_id=?",
        (identity,),
    ).fetchall()

    return (
        len(rows) == 1
        and is_admin(rows[0][0])
        and type(rows[0][1]) is str
        and bool(rows[0][1])
        and rows[0][1] != "!disabled"
        and is_admin(actor["role"])
    )


def resolve_subject(connection, username):
    rows = connection.execute(
        "SELECT user_id,name,role,digest "
        "FROM main.users WHERE name=? COLLATE NOCASE LIMIT 2",
        (username,),
    ).fetchall()

    if not rows:
        return None

    if len(rows) != 1:
        raise RuntimeError("Ambiguous permission subject")

    identity, name, role, password_digest = rows[0]

    validate_identity(identity)
    validate_username(name)

    if (
        not is_valid_role(role)
        or type(password_digest) is not str
        or not password_digest
    ):
        raise RuntimeError("Invalid permission subject")

    return {
        "user_id": identity,
        "username": name,
        "role": role,
        "is_active": password_digest != "!disabled",
    }


def timestamp(value):
    if value is None:
        return None

    return value.isoformat(timespec="microseconds")


def project_permission(connection, permission_id, rule, now):
    validate_permission_id(permission_id)

    # Validate target using the canonical individual target
    # contract without changing the actual permission origin.
    validate_rule_target(
        PermissionRule(
            rule.scope,
            rule.target,
            rule.effect,
            PermissionOrigin.INDIVIDUAL,
        )
    )

    metadata = load_permission_metadata(
        connection,
        rule.origin,
        permission_id,
    )

    target_state = "NOT_APPLICABLE"
    bound_record_id = None

    if rule.scope is PermissionScope.RECORD:
        bound_record_id = int(rule.target)

        target_state = record_identity_state(
            connection, bound_record_id
        )

        if target_state not in ("ACTIVE", "RETIRED"):
            raise RuntimeError("Unknown permission target")

    elif rule.scope is PermissionScope.BRANCH:
        binding = load_branch_binding(
            connection,
            rule.origin,
            permission_id,
        )

        bound_record_id = binding.record_id

        target_state = branch_identity_state(
            connection, binding
        )

        if target_state not in ("ACTIVE", "RETIRED"):
            raise RuntimeError("Unknown branch target")

    return {
        "permission_id": permission_id,
        "origin": rule.origin.value,
        "scope": rule.scope.value,
        "target": rule.target,
        "effect": rule.effect.value,
        "description": metadata.description,
        "reason": metadata.reason,
        "granted_by": metadata.granted_by,
        "created_at": timestamp(metadata.created_at),
        "expires_at": timestamp(metadata.expires_at),
        "revoked_at": timestamp(metadata.revoked_at),
        "revoked_by": metadata.revoked_by,
        "revoke_reason": metadata.revoke_reason,
        "lifecycle_status": permission_status(
            metadata, now=now
        ).value,
        "target_state": target_state,
        "bound_record_id": bound_record_id,
    }


def list_permission_history(connection, username):
    require_context(connection)

    subject = resolve_subject(connection, username)

    if subject is None:
        return None

    now = datetime.now(timezone.utc)
    identity = subject["user_id"]

    individual = [
        project_permission(
            connection,
            item.permission_id,
            item.rule,
            now,
        )
        for item in list_individual_permissions(
            connection, identity
        )
    ]

    department_id = get_user_department_id(
        connection, identity
    )

    effective_department_id = get_effective_department_id(
        connection, identity
    )

    department = None
    department_rules = []

    if department_id is not None:
        stored = get_department(
            connection, department_id
        )

        if stored is None:
            raise RuntimeError("Missing department")

        department = {
            "department_id": stored.department_id,
            "name": stored.name,
            "is_active": stored.is_active,
            "membership_eligible": (
                effective_department_id == department_id
            ),
        }

        for row in list_department_permissions(
            connection, department_id
        ):
            if len(row) != 10 or row[1] != department_id:
                raise RuntimeError("Invalid department permission")

            rule = PermissionRule(
                PermissionScope(row[2]),
                row[3],
                PermissionEffect(row[4]),
                PermissionOrigin.DEPARTMENT,
            )

            department_rules.append(
                project_permission(
                    connection, row[0], rule, now
                )
            )

    return {
        "subject": subject,
        "department": department,
        "individual_permissions": individual,
        "department_permissions": department_rules,
        "evaluated_at": timestamp(now),
        "effective_access_evaluated": False,
    }


def list_http_permissions(
    request,
    connection,
    *,
    cookie_name,
    username,
):
    username = validate_username(username)

    def operation(c, actor):
        return list_permission_history(c, username)

    result = execute_http_policy(
        request,
        connection,
        route_template="/api/permissions/{username}",
        cookie_name=cookie_name,
        resource_guard=ResourceGuard.PERMISSION,
        resource_check=require_permission_read_context,
        operation=operation,
    )

    if result is None:
        raise HTTPException(404, "Permission subject not found")

    return result
