'''Transactional legacy transfer completion protection.

Offline migration candidate only.
Does not publish V5 or commit the caller transaction.
'''

import hashlib
import hmac
import json

from datetime import datetime, timezone

from backend.database.legacy_permission_transfer import (
    transfer_legacy_permissions,
    read_legacy_permissions,
    prepare_legacy_permission,
    require_transfer_context,
)

from backend.database.migration_v5 import (
    verify_database_integrity,
)

from backend.permissions.department_repository import (
    require_write_context,
)

from backend.permissions.departments import normalize_utc

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
    verify_schema_fingerprint,
)

from backend.permissions.reference_integrity import (
    verify_permission_references,
)

TRANSFER_PROTECTION_VERSION = "1.0.0"

MARKER_TABLE = "legacy_permission_transfer_completion"

MARKER_SCHEMA = (
    '''
    CREATE TABLE legacy_permission_transfer_completion (
        id INTEGER PRIMARY KEY CHECK(id=1),
        source_version INTEGER NOT NULL CHECK(source_version=4),
        target_version INTEGER NOT NULL CHECK(target_version=5),
        permission_count INTEGER NOT NULL
            CHECK(typeof(permission_count)='integer'
                  AND permission_count>=0),
        source_sha256 TEXT NOT NULL
            CHECK(length(source_sha256)=64
                  AND source_sha256 NOT GLOB '*[^0-9a-f]*'),
        target_sha256 TEXT NOT NULL
            CHECK(length(target_sha256)=64
                  AND target_sha256 NOT GLOB '*[^0-9a-f]*'),
        completed_at TEXT NOT NULL
            CHECK(length(completed_at)=32),
        protection_version TEXT NOT NULL
            CHECK(protection_version='1.0.0')
    )
    ''',
    '''
    CREATE TRIGGER legacy_transfer_completion_no_update
    BEFORE UPDATE ON legacy_permission_transfer_completion
    BEGIN
        SELECT RAISE(ABORT, 'Transfer completion is immutable');
    END
    ''',
    '''
    CREATE TRIGGER legacy_transfer_completion_no_delete
    BEFORE DELETE ON legacy_permission_transfer_completion
    BEGIN
        SELECT RAISE(ABORT, 'Transfer completion is immutable');
    END
    ''',
    '''
    CREATE TRIGGER legacy_transfer_completion_no_replace
    BEFORE INSERT ON legacy_permission_transfer_completion
    WHEN EXISTS (
        SELECT 1 FROM legacy_permission_transfer_completion
    )
    BEGIN
        SELECT RAISE(ABORT, 'Transfer already completed');
    END
    ''',
)


class TransferProtectionError(RuntimeError):
    pass


def rows_digest(rows):
    payload = json.dumps(
        [list(row) for row in rows],
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    return hashlib.sha256(payload).hexdigest()


def read_target_permissions(connection):
    return tuple(
        tuple(row)
        for row in connection.execute(
            "SELECT id,user_id,scope,target,effect,"
            "description,reason,granted_by,"
            "created_at,expires_at "
            "FROM main.individual_permissions_v2 "
            "ORDER BY id"
        )
    )


def marker_exists(connection):
    return connection.execute(
        "SELECT 1 FROM main.sqlite_master "
        "WHERE type='table' AND name=?",
        (MARKER_TABLE,),
    ).fetchone() is not None


def require_offline_context(connection):
    require_write_context(connection)

    if connection.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] != 4:
        raise TransferProtectionError(
            "Unpublished V5 candidate required"
        )

    if any(
        row[1] not in ("main", "temp")
        for row in connection.execute(
            "PRAGMA database_list"
        )
    ):
        raise TransferProtectionError(
            "Attached databases not supported"
        )

    if connection.execute(
        "SELECT 1 FROM temp.sqlite_master LIMIT 1"
    ).fetchone():
        raise TransferProtectionError(
            "Temporary schema objects not supported"
        )


def verify_transfer_completion(
    connection,
    *,
    expected_schema_sha256,
):
    require_offline_context(connection)

    verify_schema_fingerprint(
        connection, expected_schema_sha256
    )

    if not marker_exists(connection):
        raise TransferProtectionError(
            "Transfer completion marker missing"
        )

    markers = connection.execute(
        "SELECT id,source_version,target_version,"
        "permission_count,source_sha256,target_sha256,"
        "completed_at,protection_version "
        "FROM main.legacy_permission_transfer_completion"
    ).fetchall()

    if len(markers) != 1:
        raise TransferProtectionError(
            "Invalid transfer completion count"
        )

    marker = tuple(markers[0])

    (
        marker_id,
        source_version,
        target_version,
        permission_count,
        source_sha,
        target_sha,
        completed_at,
        protection_version,
    ) = marker

    if (
        marker_id != 1
        or source_version != 4
        or target_version != 5
        or protection_version != TRANSFER_PROTECTION_VERSION
    ):
        raise TransferProtectionError(
            "Invalid completion metadata"
        )

    try:
        migration_time = normalize_utc(
            datetime.fromisoformat(completed_at)
        )
    except (TypeError, ValueError) as exc:
        raise TransferProtectionError(
            "Invalid completion timestamp"
        ) from exc

    if migration_time.isoformat(
        timespec="microseconds"
    ) != completed_at:
        raise TransferProtectionError(
            "Noncanonical completion timestamp"
        )

    source_rows = read_legacy_permissions(connection)
    target_rows = read_target_permissions(connection)

    if (
        len(source_rows) != permission_count
        or len(target_rows) != permission_count
    ):
        raise TransferProtectionError(
            "Permission count mismatch"
        )

    if not hmac.compare_digest(
        rows_digest(source_rows), source_sha
    ):
        raise TransferProtectionError(
            "Legacy permission data drift"
        )

    if not hmac.compare_digest(
        rows_digest(target_rows), target_sha
    ):
        raise TransferProtectionError(
            "Candidate permission data drift"
        )

    expected_rows = tuple(
        prepare_legacy_permission(
            connection, row, migration_time
        )
        for row in source_rows
    )

    if expected_rows != target_rows:
        raise TransferProtectionError(
            "Legacy and candidate permissions differ"
        )

    for table in (
        "departments",
        "department_permissions",
        "individual_permission_revocations",
        "department_permission_revocations",
        "department_permissions_branch_bindings",
    ):
        if connection.execute(
            "SELECT 1 FROM main." + table + " LIMIT 1"
        ).fetchone():
            raise TransferProtectionError(
                "Unexpected migration data: " + table
            )

    if connection.execute(
        "SELECT 1 FROM main.users "
        "WHERE department_id IS NOT NULL LIMIT 1"
    ).fetchone():
        raise TransferProtectionError(
            "Unexpected department association"
        )

    verify_permission_references(connection)
    verify_database_integrity(connection)

    return True


def complete_legacy_transfer(
    connection,
    *,
    expected_schema_sha256,
    now=None,
):
    require_offline_context(connection)

    if marker_exists(connection):
        raise TransferProtectionError(
            "Legacy transfer already completed"
        )

    require_transfer_context(
        connection, expected_schema_sha256
    )

    migration_time = normalize_utc(
        datetime.now(timezone.utc)
        if now is None else now
    )

    connection.execute(
        "SAVEPOINT aeronex_transfer_completion"
    )

    try:
        source_rows = read_legacy_permissions(connection)

        count = transfer_legacy_permissions(
            connection,
            expected_schema_sha256=expected_schema_sha256,
            now=migration_time,
        )

        target_rows = read_target_permissions(connection)

        if (
            count != len(source_rows)
            or count != len(target_rows)
        ):
            raise TransferProtectionError(
                "Transfer count mismatch"
            )

        for statement in MARKER_SCHEMA:
            connection.execute(statement)

        connection.execute(
            "INSERT INTO main."
            "legacy_permission_transfer_completion "
            "(id,source_version,target_version,"
            "permission_count,source_sha256,target_sha256,"
            "completed_at,protection_version) "
            "VALUES (1,4,5,?,?,?,?,?)",
            (
                count,
                rows_digest(source_rows),
                rows_digest(target_rows),
                migration_time.isoformat(
                    timespec="microseconds"
                ),
                TRANSFER_PROTECTION_VERSION,
            ),
        )

        final_fingerprint = schema_fingerprint(connection)

        verify_transfer_completion(
            connection,
            expected_schema_sha256=final_fingerprint,
        )

        connection.execute(
            "RELEASE SAVEPOINT aeronex_transfer_completion"
        )

        return count, final_fingerprint

    except BaseException:
        connection.execute(
            "ROLLBACK TO SAVEPOINT "
            "aeronex_transfer_completion"
        )
        connection.execute(
            "RELEASE SAVEPOINT "
            "aeronex_transfer_completion"
        )
        raise
