"""Candidate department permission persistence.

Not installed in the production schema.
Callers own session authorization, transactions and target validation.
"""

from datetime import datetime, timezone

from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)
from backend.permissions.departments import (
    validate_identity,
    validate_description,
    normalize_utc,
    department_is_eligible,
)
from backend.permissions.department_repository import (
    require_write_context,
    require_admin_identity,
    get_department,
    encode_timestamp,
    DepartmentPersistenceError,
)

DEPARTMENT_PERMISSION_SCHEMA_VERSION = "1.0.0"

SCHEMA_STATEMENTS = (
    """
    CREATE TABLE department_permissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        department_id TEXT NOT NULL,
        scope TEXT NOT NULL
            CHECK(scope IN ('category','branch','record')),
        target TEXT NOT NULL
            CHECK(length(target)>0),
        effect TEXT NOT NULL
            CHECK(effect IN ('ALLOW','DENY')),
        description TEXT NOT NULL DEFAULT ''
            CHECK(length(description)<=2000),
        reason TEXT NOT NULL
            CHECK(length(trim(reason)) BETWEEN 1 AND 2000),
        granted_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT DEFAULT NULL,
        CHECK(expires_at IS NULL OR expires_at>created_at),
        UNIQUE(department_id,scope,target,effect),
        FOREIGN KEY(department_id)
            REFERENCES departments(department_id)
            ON DELETE RESTRICT,
        FOREIGN KEY(granted_by)
            REFERENCES users(user_id)
            ON DELETE RESTRICT
    )
    """,
    """
    CREATE INDEX idx_department_permissions_department
    ON department_permissions(department_id)
    """,
    """
    CREATE INDEX idx_department_permissions_scope_target
    ON department_permissions(scope,target)
    """,
    """
    CREATE INDEX idx_department_permissions_granted_by
    ON department_permissions(granted_by)
    """,
    """
    CREATE INDEX idx_department_permissions_expiration
    ON department_permissions(expires_at)
    """,
    """
    CREATE TRIGGER department_permissions_immutable
    BEFORE UPDATE ON department_permissions
    BEGIN
        SELECT RAISE(ABORT, 'Permission rule is immutable');
    END
    """,
    """
    CREATE TRIGGER department_permissions_prevent_replacement
    BEFORE INSERT ON department_permissions
    WHEN EXISTS (
        SELECT 1 FROM department_permissions
        WHERE id=NEW.id
           OR (
               department_id=NEW.department_id
               AND scope=NEW.scope
               AND target=NEW.target
               AND effect=NEW.effect
           )
    )
    BEGIN
        SELECT RAISE(ABORT, 'Permission already exists');
    END
    """,
)


class DepartmentPermissionError(DepartmentPersistenceError):
    pass


def install_department_permission_schema(connection):
    require_write_context(connection)

    for statement in SCHEMA_STATEMENTS:
        connection.execute(statement)


def validate_reason(value):
    reason = validate_description(value)

    if not reason:
        raise ValueError("Permission reason required")

    return reason


def grant_department_permission(
    connection,
    actor_id,
    department_id,
    rule,
    *,
    reason,
    description="",
    expires_at=None,
    now=None,
):
    require_admin_identity(connection, actor_id)
    validate_identity(department_id)

    if (
        type(rule) is not PermissionRule
        or rule.origin is not PermissionOrigin.DEPARTMENT
    ):
        raise ValueError("Invalid department permission rule")

    department = get_department(connection, department_id)

    if not department_is_eligible(department):
        raise DepartmentPermissionError(
            "Active department required"
        )

    created_at = normalize_utc(
        datetime.now(timezone.utc) if now is None else now
    )

    if expires_at is not None:
        expires_at = normalize_utc(expires_at)

        if expires_at <= created_at:
            raise ValueError("Expiration must follow creation")

    cursor = connection.execute(
        "INSERT INTO department_permissions "
        "(department_id,scope,target,effect,description,"
        "reason,granted_by,created_at,expires_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (
            department_id,
            rule.scope.value,
            rule.target,
            rule.effect.value,
            validate_description(description),
            validate_reason(reason),
            actor_id,
            encode_timestamp(created_at),
            None if expires_at is None
            else encode_timestamp(expires_at),
        ),
    )

    return cursor.lastrowid


def list_department_permissions(connection, department_id):
    validate_identity(department_id)

    return list(connection.execute(
        "SELECT id,department_id,scope,target,effect,"
        "description,reason,granted_by,created_at,expires_at "
        "FROM department_permissions "
        "WHERE department_id=? ORDER BY id",
        (department_id,),
    ))
