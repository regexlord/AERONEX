'''Candidate individual permission V2 persistence.

Isolated schema. No production route or migration integration.
Caller owns transaction and authenticated administrator identity.
'''

from dataclasses import dataclass
from datetime import datetime

from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)
from backend.permissions.departments import validate_identity
from backend.permissions.department_repository import (
    require_write_context,
    require_admin_identity,
    DepartmentPersistenceError,
)
from backend.permissions.permission_metadata import (
    PermissionMetadata,
    create_permission_metadata,
)
from backend.permissions.rule_loader import require_read_context
from backend.permissions.roles import is_limited

INDIVIDUAL_PERMISSION_VERSION = "2.0.0"

VALID_CATEGORIES = frozenset({
    "document", "catalog", "image",
    "aircraft", "component", "topic",
})

MAX_RECORD_ID = 9223372036854775807


class IndividualPermissionError(DepartmentPersistenceError):
    pass


SCHEMA = (
    '''
    CREATE TABLE individual_permissions_v2 (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT NOT NULL,
        scope TEXT NOT NULL
            CHECK(scope IN ('category','branch','record')),
        target TEXT NOT NULL
            CHECK(length(target)>0 AND target=trim(target)),
        effect TEXT NOT NULL
            CHECK(effect IN ('ALLOW','DENY')),
        description TEXT NOT NULL DEFAULT ''
            CHECK(length(description)<=2000),
        reason TEXT NOT NULL
            CHECK(length(trim(reason)) BETWEEN 1 AND 2000),
        granted_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT,
        CHECK(expires_at IS NULL OR expires_at>created_at),
        UNIQUE(user_id,scope,target,effect),
        FOREIGN KEY(user_id)
            REFERENCES users(user_id) ON DELETE RESTRICT,
        FOREIGN KEY(granted_by)
            REFERENCES users(user_id) ON DELETE RESTRICT
    )
    ''',
    '''
    CREATE INDEX idx_individual_v2_user
    ON individual_permissions_v2(user_id)
    ''',
    '''
    CREATE INDEX idx_individual_v2_target
    ON individual_permissions_v2(scope,target)
    ''',
    '''
    CREATE INDEX idx_individual_v2_grantor
    ON individual_permissions_v2(granted_by)
    ''',
    '''
    CREATE TRIGGER individual_v2_no_update
    BEFORE UPDATE ON individual_permissions_v2
    BEGIN
        SELECT RAISE(ABORT,'Permission is immutable');
    END
    ''',
    '''
    CREATE TRIGGER individual_v2_no_delete
    BEFORE DELETE ON individual_permissions_v2
    BEGIN
        SELECT RAISE(ABORT,'Permission history protected');
    END
    ''',
    '''
    CREATE TRIGGER individual_v2_no_replace
    BEFORE INSERT ON individual_permissions_v2
    WHEN EXISTS (
        SELECT 1 FROM individual_permissions_v2
        WHERE id=NEW.id OR (
            user_id=NEW.user_id
            AND scope=NEW.scope
            AND target=NEW.target
            AND effect=NEW.effect
        )
    )
    BEGIN
        SELECT RAISE(ABORT,'Permission replacement forbidden');
    END
    ''',
)


def install_individual_permission_schema(connection):
    require_write_context(connection)

    for statement in SCHEMA:
        connection.execute(statement)


def validate_rule_target(rule):
    if type(rule) is not PermissionRule:
        raise ValueError("Invalid permission rule")

    if rule.origin is not PermissionOrigin.INDIVIDUAL:
        raise ValueError("Invalid permission origin")

    target = rule.target

    if rule.scope is PermissionScope.CATEGORY:
        if target not in VALID_CATEGORIES:
            raise ValueError("Invalid category")

    elif rule.scope is PermissionScope.RECORD:
        if (
            not target.isascii()
            or not target.isdigit()
            or len(target)>19
            or target.startswith("0")
            or not 0<int(target)<=MAX_RECORD_ID
        ):
            raise ValueError("Invalid record target")

    elif rule.scope is PermissionScope.BRANCH:
        if (
            len(target)>512
            or not target.isascii()
            or target!=target.upper()
            or not all(
                segment and segment.isalnum()
                for segment in target.split("-")
            )
        ):
            raise ValueError("Invalid branch target")

    return target


def require_target_exists(connection, rule):
    target = validate_rule_target(rule)

    if rule.scope is PermissionScope.CATEGORY:
        return

    if rule.scope is PermissionScope.RECORD:
        row = connection.execute(
            "SELECT id FROM records WHERE id=?",
            (int(target),),
        ).fetchone()

    else:
        row = connection.execute(
            "SELECT id FROM records "
            "WHERE code=? AND kind='topic'",
            (target,),
        ).fetchone()

    if row is None:
        raise IndividualPermissionError("Target not found")


@dataclass(frozen=True, slots=True)
class IndividualPermission:
    permission_id: int
    user_id: str
    rule: PermissionRule
    metadata: PermissionMetadata


def encode_timestamp(value):
    return value.isoformat(timespec="microseconds")


def decode_timestamp(value):
    if type(value) is not str:
        raise ValueError("Invalid timestamp")

    return datetime.fromisoformat(value)


def grant_individual_permission(
    connection,
    actor_id,
    user_id,
    rule,
    *,
    reason,
    description="",
    expires_at=None,
    now=None,
):
    require_admin_identity(connection, actor_id)
    validate_identity(user_id)

    user = connection.execute(
        "SELECT role,digest FROM users WHERE user_id=?",
        (user_id,),
    ).fetchone()

    if (
        user is None
        or not is_limited(user[0])
        or user[1]=="!disabled"
    ):
        raise IndividualPermissionError(
            "Active limited user required"
        )

    require_target_exists(connection, rule)

    metadata = create_permission_metadata(
        actor_id,
        reason=reason,
        description=description,
        expires_at=expires_at,
        now=now,
    )

    result = connection.execute(
        "INSERT INTO individual_permissions_v2 "
        "(user_id,scope,target,effect,description,reason,"
        "granted_by,created_at,expires_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (
            user_id,
            rule.scope.value,
            rule.target,
            rule.effect.value,
            metadata.description,
            metadata.reason,
            metadata.granted_by,
            encode_timestamp(metadata.created_at),
            None if metadata.expires_at is None
            else encode_timestamp(metadata.expires_at),
        ),
    )

    return IndividualPermission(
        result.lastrowid, user_id, rule, metadata
    )


def list_individual_permissions(connection, user_id):
    require_read_context(connection)
    validate_identity(user_id)

    rows = connection.execute(
        "SELECT id,user_id,scope,target,effect,"
        "description,reason,granted_by,created_at,expires_at "
        "FROM individual_permissions_v2 "
        "WHERE user_id=? ORDER BY id",
        (user_id,),
    ).fetchall()

    result = []

    for row in rows:
        try:
            if (
                type(row[0]) is not int
                or row[0]<=0
                or row[1]!=user_id
            ):
                raise ValueError("Invalid permission identity")

            rule = PermissionRule(
                PermissionScope(row[2]),
                row[3],
                PermissionEffect(row[4]),
                PermissionOrigin.INDIVIDUAL,
            )

            validate_rule_target(rule)

            metadata = PermissionMetadata(
                granted_by=row[7],
                reason=row[6],
                description=row[5],
                created_at=decode_timestamp(row[8]),
                expires_at=(
                    None if row[9] is None
                    else decode_timestamp(row[9])
                ),
            )

            if row[8]!=encode_timestamp(metadata.created_at):
                raise ValueError("Noncanonical creation time")

            if (
                metadata.expires_at is not None
                and row[9]!=encode_timestamp(metadata.expires_at)
            ):
                raise ValueError("Noncanonical expiration time")

            result.append(
                IndividualPermission(
                    row[0], row[1], rule, metadata
                )
            )

        except (ValueError, TypeError, OverflowError) as exc:
            raise IndividualPermissionError(
                "Corrupt permission data"
            ) from exc

    return tuple(result)
