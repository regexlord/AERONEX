"""Identity-bound permission audit writer for the V5 candidate."""

import json
import uuid

from datetime import datetime, timezone
from contextlib import nullcontext

from backend.database.audit_integration_v5 import (
    audit_write_scope,
    schema_version,
)

from backend.permissions.departments import validate_identity

from backend.permissions.department_repository import (
    require_admin_identity,
    require_write_context,
)

from backend.permissions.permission_lifecycle import (
    validate_permission_id,
)

from backend.permissions.model import PermissionOrigin

from backend.permissions.batch_authorization_v9 import (
    require_context,
)


PERMISSION_AUDIT_VERSION = "1.0.0"


class PermissionAuditError(RuntimeError):
    """Permission audit integrity failure."""


ACTIONS = frozenset({
    "PERMISSION_GRANTED",
    "PERMISSION_REVOKED",
})


TABLES = {
    PermissionOrigin.INDIVIDUAL: (
        "individual_permissions_v2",
        "user_id",
        "individual_permission_revocations",
    ),
    PermissionOrigin.DEPARTMENT: (
        "department_permissions",
        "department_id",
        "department_permission_revocations",
    ),
}


def canonical_actor(connection, actor_id):

    validate_identity(actor_id)

    require_admin_identity(connection, actor_id)

    rows = connection.execute(
        "SELECT user_id,name,role FROM main.users "
        "WHERE user_id=?",
        (actor_id,),
    ).fetchall()

    if (
        len(rows) != 1
        or rows[0][0] != actor_id
        or rows[0][2] != "01"
        or type(rows[0][1]) is not str
        or not rows[0][1]
    ):
        raise PermissionAuditError(
            "Invalid audit actor"
        )

    return tuple(rows[0])


def permission_snapshot(
    connection,
    origin,
    permission_id,
):

    if type(origin) is not PermissionOrigin:
        raise PermissionAuditError(
            "Invalid permission origin"
        )

    validate_permission_id(permission_id)

    table, subject_column, revocations = TABLES[origin]

    rows = connection.execute(
        f"SELECT {subject_column},scope,target,effect,"
        f"granted_by,created_at,expires_at "
        f"FROM main.{table} WHERE id=?",
        (permission_id,),
    ).fetchall()

    if len(rows) != 1:
        raise PermissionAuditError(
            "Permission audit target unavailable"
        )

    row = tuple(rows[0])

    validate_identity(row[0])
    validate_identity(row[4])

    if row[1] not in (
        "category", "branch", "record"
    ):
        raise PermissionAuditError(
            "Invalid permission scope"
        )

    if row[3] not in ("ALLOW", "DENY"):
        raise PermissionAuditError(
            "Invalid permission effect"
        )

    if (
        type(row[2]) is not str
        or not row[2]
        or len(row[2]) > 512
    ):
        raise PermissionAuditError(
            "Invalid permission target"
        )

    revoked = connection.execute(
        f"SELECT revoked_by,revoked_at "
        f"FROM main.{revocations} "
        f"WHERE permission_id=?",
        (permission_id,),
    ).fetchall()

    if len(revoked) > 1:
        raise PermissionAuditError(
            "Duplicate revocation"
        )

    if revoked:
        validate_identity(revoked[0][0])

    return {
        "permission_id": permission_id,
        "origin": origin.value,
        "subject_id": row[0],
        "scope": row[1],
        "target": row[2],
        "effect": row[3],
        "granted_by": row[4],
        "created_at": row[5],
        "expires_at": row[6],
        "revoked_by": (
            revoked[0][0] if revoked else None
        ),
        "revoked_at": (
            revoked[0][1] if revoked else None
        ),
    }


def encode_snapshot(snapshot):

    return json.dumps(
        snapshot,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def write_permission_audit(
    connection,
    actor_id,
    *,
    origin,
    permission_id,
    action,
):

    require_write_context(connection)
    require_context(connection)

    if (
        type(action) is not str
        or action not in ACTIONS
    ):
        raise PermissionAuditError(
            "Invalid permission audit action"
        )

    actor = canonical_actor(
        connection,
        actor_id,
    )

    snapshot = permission_snapshot(
        connection,
        origin,
        permission_id,
    )

    if action == "PERMISSION_GRANTED":

        if (
            snapshot["granted_by"] != actor_id
            or snapshot["revoked_by"] is not None
        ):
            raise PermissionAuditError(
                "Grant audit actor mismatch"
            )

        old_value = None

    else:

        if snapshot["revoked_by"] != actor_id:
            raise PermissionAuditError(
                "Revocation audit actor mismatch"
            )

        previous = dict(snapshot)
        previous["revoked_by"] = None
        previous["revoked_at"] = None

        old_value = encode_snapshot(previous)

    target_type = origin.value + "_permission"
    target_id = str(permission_id)

    event_id = str(uuid.uuid4())

    timestamp = datetime.now(
        timezone.utc
    ).isoformat(
        timespec="milliseconds"
    ).replace("+00:00", "Z")

    details = (
        "Permission granted"
        if action == "PERMISSION_GRANTED"
        else "Permission revoked"
    )

    expected = (
        event_id,
        timestamp,
        actor[0],
        actor[1],
        actor[2],
        "permissions",
        action,
        target_type,
        target_id,
        old_value,
        encode_snapshot(snapshot),
        "success",
        details,
    )

    connection.execute(
        "SAVEPOINT permission_audit_write"
    )

    try:

        duplicate = connection.execute(
            "SELECT 1 FROM main.audit_logs "
            "WHERE module=? AND action=? "
            "AND target_type=? AND target_id=? "
            "LIMIT 1",
            (
                "permissions",
                action,
                target_type,
                target_id,
            ),
        ).fetchone()

        if duplicate is not None:
            raise PermissionAuditError(
                "Duplicate permission audit event"
            )

        scope = (
            audit_write_scope(connection, event_id)
            if schema_version(connection) == 5
            else nullcontext(connection)
        )

        with scope:
            connection.execute(
                """
                INSERT INTO main.audit_logs (
                    event_id,timestamp,user_id,
                    username,role,module,action,
                    target_type,target_id,
                    old_value,new_value,result,details
                )
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                expected,
            )

            rows = connection.execute(
                """
                SELECT event_id,timestamp,user_id,
                       username,role,module,action,
                       target_type,target_id,
                       old_value,new_value,result,details
                FROM main.audit_logs
                WHERE event_id=?
                """,
                (event_id,),
            ).fetchall()

            if (
                len(rows) != 1
                or tuple(rows[0]) != expected
            ):
                raise PermissionAuditError(
                    "Audit event verification failed"
                )

        connection.execute(
            "RELEASE permission_audit_write"
        )

        return event_id

    except BaseException:

        connection.execute(
            "ROLLBACK TO permission_audit_write"
        )

        connection.execute(
            "RELEASE permission_audit_write"
        )

        raise
