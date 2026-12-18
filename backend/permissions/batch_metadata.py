"""Candidate batch permission metadata loading.

Preserves lifecycle validation for historical rules.
Caller owns the database transaction.
No cross-request caching or production integration.
"""

from datetime import datetime

from backend.permissions.departments import (
    validate_identity,
)
from backend.permissions.model import PermissionOrigin
from backend.permissions.permission_lifecycle import (
    table_names,
    timestamp,
    validate_permission_id,
    PermissionLifecycleError,
)
from backend.permissions.permission_metadata import (
    PermissionMetadata,
)
from backend.permissions.rule_loader import (
    require_read_context,
)

BATCH_METADATA_VERSION = "1.0.0"


def decode_permission_metadata(row):

    if len(row) != 8:
        raise PermissionLifecycleError(
            "Invalid metadata row"
        )

    try:

        metadata = PermissionMetadata(
            granted_by=row[0],
            reason=row[1],
            description=row[2],
            created_at=datetime.fromisoformat(row[3]),
            expires_at=(
                None if row[4] is None
                else datetime.fromisoformat(row[4])
            ),
            revoked_at=(
                None if row[5] is None
                else datetime.fromisoformat(row[5])
            ),
            revoked_by=row[6],
            revoke_reason=row[7],
        )

        for raw, parsed in (
            (row[3], metadata.created_at),
            (row[4], metadata.expires_at),
            (row[5], metadata.revoked_at),
        ):

            if raw is not None and raw != timestamp(parsed):

                raise ValueError(
                    "Noncanonical timestamp"
                )

        return metadata

    except (ValueError, TypeError, OverflowError) as exc:

        raise PermissionLifecycleError(
            "Corrupt lifecycle metadata"
        ) from exc


def load_subject_metadata(connection, origin, subject_id):

    require_read_context(connection)

    if type(origin) is not PermissionOrigin:

        raise PermissionLifecycleError(
            "Invalid permission origin"
        )

    validate_identity(subject_id)

    parent, revocations = table_names(origin)

    subject = (
        "user_id"
        if origin is PermissionOrigin.INDIVIDUAL
        else "department_id"
    )

    rows = connection.execute(
        f"""
        SELECT p.id,p.{subject},
               p.granted_by,p.reason,p.description,
               p.created_at,p.expires_at,
               r.revoked_at,r.revoked_by,r.reason
        FROM {parent} p
        LEFT JOIN {revocations} r
            ON r.permission_id=p.id
        WHERE p.{subject}=?
        ORDER BY p.id
        """,
        (subject_id,),
    ).fetchall()

    result = {}

    for row in rows:

        permission_id = row[0]

        validate_permission_id(permission_id)

        if row[1] != subject_id:

            raise PermissionLifecycleError(
                "Permission subject mismatch"
            )

        if permission_id in result:

            raise PermissionLifecycleError(
                "Duplicate permission metadata"
            )

        result[permission_id] = (
            decode_permission_metadata(row[2:])
        )

    return result
