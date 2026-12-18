'''Offline V4 legacy permission transfer candidate.

Not an application permission grant API.
Requires a caller-owned migration transaction.
Does not commit or publish the schema version.
'''

from datetime import datetime, timezone

from backend.database.migration_v5 import (
    verify_database_integrity,
)

from backend.permissions.department_repository import (
    require_write_context,
)

from backend.permissions.departments import (
    validate_identity,
    normalize_utc,
)

from backend.permissions.roles import is_valid_role

from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)

from backend.permissions.individual_permission_repository import (
    require_target_exists,
)

from backend.permissions.permission_metadata import (
    create_permission_metadata,
)

from backend.permissions.reference_integrity import (
    verify_permission_references,
)

from backend.permissions.schema_fingerprint import (
    verify_schema_fingerprint,
)

LEGACY_TRANSFER_VERSION = "1.0.0"

LEGACY_REASON = (
    "Migrated from V4 legacy permission; "
    "original justification unavailable."
)

LEGACY_COLUMNS = (
    "id,user_id,scope,target,granted_by,created_at"
)

CANDIDATE_TABLES = (
    "individual_permissions_v2",
    "department_permissions",
    "individual_permission_revocations",
    "department_permission_revocations",
    "individual_permissions_v2_branch_bindings",
    "department_permissions_branch_bindings",
    "departments",
)


class LegacyTransferError(RuntimeError):
    pass


def convert_legacy_timestamp(value):
    if type(value) is not str or len(value) != 19:
        raise LegacyTransferError(
            "Invalid legacy timestamp"
        )

    try:
        parsed = datetime.strptime(
            value, "%Y-%m-%d %H:%M:%S"
        )
    except ValueError as exc:
        raise LegacyTransferError(
            "Invalid legacy timestamp"
        ) from exc

    canonical = (
        parsed.isoformat(
            sep=" ", timespec="seconds"
        )
    )

    if canonical != value:
        raise LegacyTransferError(
            "Noncanonical legacy timestamp"
        )

    return parsed.replace(tzinfo=timezone.utc)


def require_transfer_context(
    connection, expected_schema_sha256
):
    require_write_context(connection)

    if connection.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] != 4:
        raise LegacyTransferError(
            "Transfer requires unpublished V5 candidate"
        )

    if any(
        row[1] not in ("main", "temp")
        for row in connection.execute(
            "PRAGMA database_list"
        )
    ):
        raise LegacyTransferError(
            "Attached databases not supported"
        )

    if connection.execute(
        "SELECT 1 FROM temp.sqlite_master LIMIT 1"
    ).fetchone():
        raise LegacyTransferError(
            "Temporary schema objects not supported"
        )

    if connection.execute(
        "SELECT 1 FROM main.sqlite_master "
        "WHERE type='table' AND name=?",
        ("legacy_permission_transfer_completion",),
    ).fetchone() is not None:
        raise LegacyTransferError(
            "Legacy transfer already completed"
        )

    verify_schema_fingerprint(
        connection, expected_schema_sha256
    )

    verify_database_integrity(connection)

    for table in CANDIDATE_TABLES:
        if connection.execute(
            "SELECT 1 FROM main." + table + " LIMIT 1"
        ).fetchone():
            raise LegacyTransferError(
                "Candidate permission data must be empty"
            )

    if connection.execute(
        "SELECT 1 FROM main.users "
        "WHERE department_id IS NOT NULL LIMIT 1"
    ).fetchone():
        raise LegacyTransferError(
            "Unexpected department association"
        )


def require_historical_identity(connection, user_id):
    validate_identity(user_id)

    row = connection.execute(
        "SELECT u.role FROM main.users u "
        "JOIN main.user_identity_registry r "
        "ON r.user_id=u.user_id "
        "WHERE u.user_id=?",
        (user_id,),
    ).fetchone()

    if row is None or not is_valid_role(row[0]):
        raise LegacyTransferError(
            "Invalid historical user identity"
        )


def read_legacy_permissions(connection):
    return tuple(
        tuple(row)
        for row in connection.execute(
            "SELECT " + LEGACY_COLUMNS
            + " FROM main.user_permissions ORDER BY id"
        )
    )


def prepare_legacy_permission(
    connection, row, migration_time
):
    legacy_id, user_id, scope, target, grantor, created = row

    if type(legacy_id) is not int or legacy_id <= 0:
        raise LegacyTransferError(
            "Invalid legacy permission identity"
        )

    require_historical_identity(connection, user_id)
    require_historical_identity(connection, grantor)

    rule = PermissionRule(
        PermissionScope(scope),
        target,
        PermissionEffect.ALLOW,
        PermissionOrigin.INDIVIDUAL,
    )

    require_target_exists(connection, rule)

    created_at = convert_legacy_timestamp(created)

    if created_at > migration_time:
        raise LegacyTransferError(
            "Future legacy permission timestamp"
        )

    metadata = create_permission_metadata(
        grantor,
        reason=LEGACY_REASON,
        description="Legacy permission ID: " + str(legacy_id),
        now=created_at,
    )

    return (
        legacy_id,
        user_id,
        rule.scope.value,
        rule.target,
        rule.effect.value,
        metadata.description,
        metadata.reason,
        metadata.granted_by,
        metadata.created_at.isoformat(
            timespec="microseconds"
        ),
        None,
    )


def transfer_legacy_permissions(
    connection,
    *,
    expected_schema_sha256,
    now=None,
):
    '''Transfer legacy rows, preserving their original IDs.

    Historical provenance is copied, not re-authorized.
    The caller must establish trusted source provenance.
    '''

    require_transfer_context(
        connection, expected_schema_sha256
    )

    migration_time = normalize_utc(
        datetime.now(timezone.utc)
        if now is None else now
    )

    connection.execute(
        "SAVEPOINT aeronex_legacy_transfer"
    )

    try:
        legacy_rows = read_legacy_permissions(connection)

        prepared = tuple(
            prepare_legacy_permission(
                connection, row, migration_time
            )
            for row in legacy_rows
        )

        for row in prepared:
            connection.execute(
                "INSERT INTO main.individual_permissions_v2 "
                "(id,user_id,scope,target,effect,description,"
                "reason,granted_by,created_at,expires_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                row,
            )

        actual = tuple(
            tuple(row)
            for row in connection.execute(
                "SELECT id,user_id,scope,target,effect,"
                "description,reason,granted_by,"
                "created_at,expires_at "
                "FROM main.individual_permissions_v2 "
                "ORDER BY id"
            )
        )

        if actual != prepared:
            raise LegacyTransferError(
                "Transferred permission metadata mismatch"
            )

        if read_legacy_permissions(connection) != legacy_rows:
            raise LegacyTransferError(
                "Legacy permission preservation failure"
            )

        verify_permission_references(connection)
        verify_database_integrity(connection)

        verify_schema_fingerprint(
            connection, expected_schema_sha256
        )

        if connection.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0] != 4:
            raise LegacyTransferError(
                "Unexpected schema version publication"
            )

        connection.execute(
            "RELEASE SAVEPOINT aeronex_legacy_transfer"
        )

        return len(prepared)

    except BaseException:
        connection.execute(
            "ROLLBACK TO SAVEPOINT aeronex_legacy_transfer"
        )
        connection.execute(
            "RELEASE SAVEPOINT aeronex_legacy_transfer"
        )
        raise
