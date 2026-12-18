"""Candidate transaction-bound permission HTTP adapters."""

from fastapi import HTTPException

from backend.permissions.api_policy import ResourceGuard
from backend.permissions.http_policy_enforcement import execute_http_policy
from backend.permissions.batch_authorization_v9 import require_context
from backend.permissions.department_repository import require_admin_identity
from backend.permissions.departments import validate_identity

from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)

from backend.permissions.permission_metadata import validate_reason
from backend.permissions.audited_mutations import (
    grant_audited_permission as grant_permission_by_identity,
)

from backend.permissions.permission_lifecycle import (
    validate_permission_id,
)

from backend.permissions.audited_mutations import (
    revoke_audited_permission as revoke_permission,
)

PERMISSION_HTTP_ADAPTER_VERSION = "1.1.0"


def require_permission_context(connection, actor):
    require_context(connection)
    require_admin_identity(connection, actor["user_id"])
    return True


def parse_permission_origin(origin):
    if type(origin) is not str:
        raise ValueError("Invalid permission origin")

    return PermissionOrigin(origin)


def parse_permission_rule(scope, target, effect, origin):
    if any(
        type(value) is not str
        for value in (scope, target, effect, origin)
    ):
        raise ValueError("Invalid permission rule")

    return PermissionRule(
        scope=PermissionScope(scope),
        target=target,
        effect=PermissionEffect(effect),
        origin=parse_permission_origin(origin),
    )


def grant_http_permission(
    request,
    connection,
    *,
    cookie_name,
    route_template="/api/permissions/grant",
    subject_id,
    scope,
    target,
    effect,
    origin,
    reason,
    description="",
    expires_at=None,
):
    if type(route_template) is not str or route_template not in (
        "/api/permissions/grant",
        "/api/management/permissions/grant",
    ):
        raise HTTPException(503, "Permission service unavailable")

    try:
        validate_identity(subject_id)

        rule = parse_permission_rule(
            scope, target, effect, origin
        )

        reason = validate_reason(reason)

    except (ValueError, TypeError):
        raise HTTPException(
            400, "Invalid permission parameters"
        ) from None

    def operation(c, actor):
        result = grant_permission_by_identity(
            c,
            actor["user_id"],
            subject_id,
            rule,
            reason=reason,
            description=description,
            expires_at=expires_at,
        )

        permission_id = (
            result.permission_id
            if rule.origin is PermissionOrigin.INDIVIDUAL
            else result
        )

        validate_permission_id(permission_id)

        return {
            "permission_id": permission_id,
            "origin": rule.origin.value,
            "effect": rule.effect.value,
            "scope": rule.scope.value,
        }

    return execute_http_policy(
        request,
        connection,
        route_template=route_template,
        cookie_name=cookie_name,
        resource_guard=ResourceGuard.PERMISSION,
        resource_check=require_permission_context,
        operation=operation,
    )


def revoke_http_permission(
    request,
    connection,
    *,
    cookie_name,
    route_template="/api/permissions/{permission_id}",
    origin,
    permission_id,
    reason,
):
    if type(route_template) is not str or route_template not in (
        "/api/permissions/{permission_id}",
        "/api/management/permissions/revoke",
    ):
        raise HTTPException(503, "Permission service unavailable")

    try:
        parsed_origin = parse_permission_origin(origin)
        validate_permission_id(permission_id)
        reason = validate_reason(reason)

    except (ValueError, TypeError):
        raise HTTPException(
            400, "Invalid permission parameters"
        ) from None

    def operation(c, actor):
        result = revoke_permission(
            c,
            actor["user_id"],
            parsed_origin,
            permission_id,
            reason=reason,
        )

        if (
            result.permission_id != permission_id
            or result.origin is not parsed_origin
            or result.revoked_by != actor["user_id"]
        ):
            raise RuntimeError(
                "Permission revocation identity mismatch"
            )

        return {
            "permission_id": result.permission_id,
            "origin": result.origin.value,
            "revoked": True,
        }

    return execute_http_policy(
        request,
        connection,
        route_template=route_template,
        cookie_name=cookie_name,
        resource_guard=ResourceGuard.PERMISSION,
        resource_check=require_permission_context,
        operation=operation,
    )


def grant_http_permission_by_username(
    request,
    connection,
    *,
    cookie_name,
    username,
    scope,
    target,
    reason,
):
    """Resolve a legacy username inside the V5 write boundary."""

    from backend.permissions.http_permission_listing import (
        resolve_subject,
        validate_username,
    )
    from backend.permissions.roles import is_limited

    username = validate_username(username)

    try:
        rule = parse_permission_rule(
            scope, target, "ALLOW", "individual"
        )
        reason = validate_reason(reason)
    except (ValueError, TypeError):
        raise HTTPException(
            400, "Invalid permission parameters"
        ) from None

    def operation(c, actor):
        subject = resolve_subject(c, username)

        if subject is None:
            raise HTTPException(404, "User not found")

        if not is_limited(subject["role"]):
            raise HTTPException(
                400, "Permissions apply to Limited users"
            )

        if not subject["is_active"]:
            raise HTTPException(
                400, "Active limited user required"
            )

        result = grant_permission_by_identity(
            c,
            actor["user_id"],
            subject["user_id"],
            rule,
            reason=reason,
        )

        validate_permission_id(result.permission_id)

        return {
            "success": True,
            "permission_id": result.permission_id,
            "origin": "individual",
            "effect": "ALLOW",
            "scope": rule.scope.value,
        }

    return execute_http_policy(
        request,
        connection,
        route_template="/api/permissions/grant",
        cookie_name=cookie_name,
        resource_guard=ResourceGuard.PERMISSION,
        resource_check=require_permission_context,
        operation=operation,
    )

