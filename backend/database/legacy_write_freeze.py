from backend.database.transfer_completion import (
    verify_transfer_completion,
    require_offline_context,
    rows_digest,
)

from backend.database.legacy_permission_transfer import (
    read_legacy_permissions,
)

from backend.database.migration_v5 import (
    verify_database_integrity,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
    verify_schema_fingerprint,
    canonical_sql,
)


LEGACY_FREEZE_VERSION = "1.0.0"

FREEZE_MESSAGE = "Legacy permission archive is read-only"

CLEANUP_TRIGGER = "permissions_cleanup_record"

FREEZE_TRIGGERS = {
    operation: (
        "CREATE TRIGGER legacy_permissions_no_"
        + operation.lower()
        + " BEFORE "
        + operation
        + " ON user_permissions "
        + "BEGIN SELECT RAISE(ABORT, "
        + "'Legacy permission archive is read-only'); END"
    )
    for operation in ("INSERT", "UPDATE", "DELETE")
}


class LegacyFreezeError(RuntimeError):
    pass


def schema_object(connection, name):

    return connection.execute(
        "SELECT type,tbl_name,sql "
        "FROM main.sqlite_master WHERE name=?",
        (name,),
    ).fetchone()


def verify_legacy_archive(connection):

    marker = connection.execute(
        "SELECT permission_count,source_sha256 "
        "FROM main.legacy_permission_transfer_completion "
        "WHERE id=1"
    ).fetchone()

    if marker is None:
        raise LegacyFreezeError(
            "Transfer completion marker missing"
        )

    rows = read_legacy_permissions(connection)

    if len(rows) != marker[0]:
        raise LegacyFreezeError(
            "Legacy archive count mismatch"
        )

    if rows_digest(rows) != marker[1]:
        raise LegacyFreezeError(
            "Legacy archive digest mismatch"
        )

    return True


def verify_freeze_structure(connection):

    if schema_object(
        connection,
        CLEANUP_TRIGGER,
    ) is not None:

        raise LegacyFreezeError(
            "Legacy cleanup trigger still present"
        )

    for operation, expected in FREEZE_TRIGGERS.items():

        name = (
            "legacy_permissions_no_"
            + operation.lower()
        )

        row = schema_object(connection, name)

        if (
            row is None
            or row[0] != "trigger"
            or row[1] != "user_permissions"
            or canonical_sql(row[2])
            != canonical_sql(expected)
        ):

            raise LegacyFreezeError(
                "Invalid legacy freeze trigger: "
                + name
            )

    return True


def verify_legacy_freeze(
    connection,
    *,
    expected_schema_sha256,
):

    require_offline_context(connection)

    verify_schema_fingerprint(
        connection,
        expected_schema_sha256,
    )

    verify_freeze_structure(connection)
    verify_legacy_archive(connection)
    verify_database_integrity(connection)

    return True


def install_legacy_write_freeze(
    connection,
    *,
    expected_schema_sha256,
):

    require_offline_context(connection)

    for operation in FREEZE_TRIGGERS:

        name = (
            "legacy_permissions_no_"
            + operation.lower()
        )

        if schema_object(connection, name):
            raise LegacyFreezeError(
                "Legacy freeze already installed"
            )

    verify_transfer_completion(
        connection,
        expected_schema_sha256=expected_schema_sha256,
    )

    cleanup = schema_object(
        connection,
        CLEANUP_TRIGGER,
    )

    if (
        cleanup is None
        or cleanup[0] != "trigger"
        or cleanup[1] != "records"
    ):

        raise LegacyFreezeError(
            "Expected legacy cleanup trigger missing"
        )

    connection.execute(
        "SAVEPOINT aeronex_legacy_freeze"
    )

    try:

        connection.execute(
            "DROP TRIGGER main.permissions_cleanup_record"
        )

        for statement in FREEZE_TRIGGERS.values():
            connection.execute(statement)

        final = schema_fingerprint(connection)

        verify_legacy_freeze(
            connection,
            expected_schema_sha256=final,
        )

        # The transfer must still be identical
        # at the point where the archive is frozen.

        verify_transfer_completion(
            connection,
            expected_schema_sha256=final,
        )

        connection.execute(
            "RELEASE aeronex_legacy_freeze"
        )

        return final

    except BaseException:

        connection.execute(
            "ROLLBACK TO aeronex_legacy_freeze"
        )

        connection.execute(
            "RELEASE aeronex_legacy_freeze"
        )

        raise
