from backend.permissions.roles import is_limited
from backend.authentication.auth import authorize_transaction

from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel

from backend.database.db import db
from backend.database.transactions import write_transaction
from backend.database.transactions import read_transaction
from backend.audit.logger import log_event
from backend.authentication.auth import auth
from backend.permissions.access import (
    resolve_actor_identity,
    VALID_CATEGORIES
)
from backend.documents.validation import validate_code


from contextlib import closing

from backend.permissions.http_permission_adapters import (
    grant_http_permission_by_username,
    revoke_http_permission,
)

from backend.permissions.http_permission_listing import (
    list_http_permissions,
)


def permission_schema_version(connection):
    # Compatibility dispatch version, not raw SQLite version.
    # Audit-only V5 retains the legacy permission engine.
    from backend.database.unified_migration_v5 import schema_state

    try:
        state = schema_state(connection)
    except Exception as exc:
        raise HTTPException(
            503, "Operation unavailable"
        ) from exc

    if state == "UNIFIED_V5":
        return 5

    if state in ("V4", "AUDIT_ONLY_V5"):
        return 4

    raise HTTPException(
        503, "Operation unavailable"
    )


router = APIRouter()


class PermissionRequest(BaseModel):
    username: str
    scope: str
    target: str


def get_limited_user(c, username):
    row = c.execute(
        "SELECT user_id, role FROM users WHERE name=?",
        (username,)
    ).fetchone()

    if not row:
        raise HTTPException(404, "User not found")

    if not is_limited(row["role"]):
        raise HTTPException(
            400, "Permissions apply to Limited users"
        )

    return row["user_id"]


def validate_target(c, scope, target):
    target = target.strip()

    if scope == "category":
        target = target.lower()

        if target not in VALID_CATEGORIES:
            raise HTTPException(400, "Invalid category")

    elif scope == "branch":
        target = validate_code(target)

        row = c.execute(
            "SELECT id FROM records "
            "WHERE code=? AND kind='topic'",
            (target,)
        ).fetchone()

        if not row:
            raise HTTPException(404, "Branch not found")

    elif scope == "record":
        if not target.isascii() or not target.isdigit():
            raise HTTPException(400, "Invalid record ID")

        target = target.lstrip("0") or "0"

        row = c.execute(
            "SELECT id FROM records WHERE CAST(id AS TEXT)=?",
            (target,)
        ).fetchone()

        if not row:
            raise HTTPException(404, "Record not found")

    else:
        raise HTTPException(400, "Invalid permission scope")

    return target


@router.get("/api/permissions/{username}")
def list_permissions(username: str, req: Request):
    actor = auth(req, True)

    with closing(db()) as connection:
        from backend.database.unified_migration_v5 import schema_state
        dispatch_version = permission_schema_version(connection)
        initial_schema = schema_state(connection)

        if dispatch_version == 5:
            result = list_http_permissions(
                req,
                connection,
                cookie_name="session",
                username=username,
            )

            if not is_limited(result["subject"]["role"]):
                raise HTTPException(
                    400, "Permissions apply to Limited users"
                )

            # Preserve the legacy UI list contract.
            # Only active individual ALLOW rules are exposed
            # through this compatibility projection.
            return [
                {
                    "id": item["permission_id"],
                    "scope": item["scope"],
                    "target": item["target"],
                    "created_at": item["created_at"],
                }
                for item in result["individual_permissions"]
                if item["effect"] == "ALLOW"
                and item["lifecycle_status"] == "ACTIVE"
                and item["target_state"] in (
                    "ACTIVE", "NOT_APPLICABLE"
                )
            ]

        with read_transaction(connection) as c:
            actor = authorize_transaction(c, req, actor, admin=True)
            if (
                permission_schema_version(c) != 4
                or schema_state(c) != initial_schema
            ):
                raise HTTPException(503, "Operation unavailable")
            user_id = get_limited_user(c, username)

            return [
                dict(row) for row in c.execute(
                    "SELECT id, scope, target, created_at "
                    "FROM user_permissions WHERE user_id=? "
                    "ORDER BY scope, target",
                    (user_id,)
                )
            ]


@router.post("/api/permissions/grant")
def grant_permission(x: PermissionRequest, req: Request):
    with closing(db()) as connection:
        from backend.database.unified_migration_v5 import schema_state
        dispatch_version = permission_schema_version(connection)
        initial_schema = schema_state(connection)

        if dispatch_version == 5:
            return grant_http_permission_by_username(
                req,
                connection,
                cookie_name="session",
                username=x.username,
                scope=x.scope,
                target=x.target,
                reason="Individual permission granted via management UI",
            )

    actor = auth(req, True)

    with db() as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        with write_transaction(connection) as c:

            actor = authorize_transaction(c, req, actor, admin=True)
            if (
                permission_schema_version(c) != 4
                or schema_state(c) != initial_schema
            ):
                raise HTTPException(503, "Operation unavailable")
            user_id = get_limited_user(c, x.username)
            granted_by = resolve_actor_identity(c, actor)
            target = validate_target(c, x.scope, x.target)

            result = c.execute(
                "INSERT INTO user_permissions "
                "(user_id, scope, target, granted_by) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT(user_id, scope, target) DO NOTHING",
                (user_id, x.scope, target, granted_by)
            )

            if result.rowcount:
                log_event(
                    c,
                    actor=actor,
                    module="permissions",
                    action="PERMISSION_GRANTED",
                    target_type="user",
                    target_id=user_id,
                    new_value={
                        "name": x.username,
                        "scope": x.scope,
                        "target": target
                    }
                )

    return {"success": True}


@router.delete("/api/permissions/{permission_id}")
def revoke_permission(permission_id: int, req: Request):
    with closing(db()) as connection:
        from backend.database.unified_migration_v5 import schema_state
        dispatch_version = permission_schema_version(connection)
        initial_schema = schema_state(connection)

        if dispatch_version == 5:
            result = revoke_http_permission(
                req,
                connection,
                cookie_name="session",
                origin="individual",
                permission_id=permission_id,
                reason="Individual permission revoked via management UI",
            )

            return {"success": True, **result}

    actor = auth(req, True)

    with db() as connection:
        with write_transaction(connection) as c:

            actor = authorize_transaction(c, req, actor, admin=True)
            if (
                permission_schema_version(c) != 4
                or schema_state(c) != initial_schema
            ):
                raise HTTPException(503, "Operation unavailable")
            permission = c.execute(
                "SELECT p.*, u.name FROM user_permissions p "
                "JOIN users u ON u.user_id=p.user_id "
                "WHERE p.id=?",
                (permission_id,)
            ).fetchone()

            if not permission:
                raise HTTPException(404, "Permission not found")

            result = c.execute(
                "DELETE FROM user_permissions WHERE id=?",
                (permission_id,)
            )

            if not result.rowcount:
                raise HTTPException(404, "Permission not found")

            log_event(
                c,
                actor=actor,
                module="permissions",
                action="PERMISSION_REVOKED",
                target_type="user",
                target_id=permission["user_id"],
                old_value={
                    "name": permission["name"],
                    "scope": permission["scope"],
                    "target": permission["target"]
                }
            )

    return {"success": True}
