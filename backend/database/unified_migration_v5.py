
from backend.database.atomic_migration_v5 import (
    prepare_atomic_v5_candidate,
)
from backend.database.audit_integration_v5 import (
    migrate_v4_to_v5,
    verify_v5,
)
from backend.database.legacy_write_freeze import (
    verify_freeze_structure,
    verify_legacy_archive,
)
from backend.database.migration_v5 import (
    verify_database_integrity,
)
from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)
from backend.permissions.reference_integrity import (
    verify_permission_references,
)
from backend.permissions.record_identity import (
    verify_record_identity_registry,
)

RBAC_TABLES = frozenset({
    "departments",
    "department_permissions",
    "individual_permissions_v2",
    "user_identity_registry",
    "record_identity_registry",
    "legacy_permission_transfer_completion",
    "individual_permission_revocations",
    "department_permission_revocations",
})

class UnifiedMigrationError(RuntimeError):
    pass

def schema_state(connection):

    version = connection.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0]

    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM main.sqlite_master "
            "WHERE type='table'"
        )
    }

    present = RBAC_TABLES.intersection(tables)

    if version == 4 and not present:
        return "V4"

    if version == 5 and not present:
        return "AUDIT_ONLY_V5"

    if version == 5 and present == RBAC_TABLES:
        return "UNIFIED_V5"

    raise UnifiedMigrationError(
        "Unsupported or incomplete schema"
    )

def verify_unified_v5(connection):

    if not connection.in_transaction:
        raise UnifiedMigrationError(
            "Active transaction required"
        )

    if schema_state(connection) != "UNIFIED_V5":
        raise UnifiedMigrationError(
            "Unified schema required"
        )

    chain = verify_v5(connection)

    verify_freeze_structure(connection)
    verify_legacy_archive(connection)
    verify_permission_references(connection)
    verify_record_identity_registry(connection)
    verify_database_integrity(connection)

    return chain

def _migrate_unified_v5_base(connection):

    if not connection.in_transaction:
        raise UnifiedMigrationError(
            "Caller-owned transaction required"
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise UnifiedMigrationError(
            "Foreign keys required"
        )

    state = schema_state(connection)

    if state == "UNIFIED_V5":
        return verify_unified_v5(connection)

    connection.execute(
        "SAVEPOINT ax_unified_v5"
    )

    try:
        verify_database_integrity(connection)

        previous_chain = None

        if state == "AUDIT_ONLY_V5":
            previous_chain = verify_v5(connection)

            # Transaction-local compatibility with
            # the unpublished RBAC migration engine.
            # Existing audit objects remain untouched.
            connection.execute(
                "PRAGMA main.user_version=4"
            )

        fingerprint = schema_fingerprint(connection)

        prepare_atomic_v5_candidate(
            connection,
            expected_source_schema_sha256=fingerprint,
        )

        if previous_chain is None:
            migrate_v4_to_v5(connection)

        else:
            connection.execute(
                "PRAGMA main.user_version=5"
            )

            if verify_v5(connection) != previous_chain:
                raise UnifiedMigrationError(
                    "Existing audit chain changed"
                )

        result = verify_unified_v5(connection)

        connection.execute(
            "RELEASE SAVEPOINT ax_unified_v5"
        )

        return result

    except BaseException:
        connection.execute(
            "ROLLBACK TO SAVEPOINT ax_unified_v5"
        )

        connection.execute(
            "RELEASE SAVEPOINT ax_unified_v5"
        )

        raise


def migrate_unified_v5(connection):
    """Install the unified schema and configuration extension atomically."""

    from backend.s1000d.configuration import (
        install_configuration_schema,
        verify_configuration_schema,
    )

    if not connection.in_transaction:
        raise UnifiedMigrationError(
            "Caller-owned transaction required"
        )

    connection.execute(
        "SAVEPOINT ax_configuration_startup"
    )

    try:
        previous_chain = _migrate_unified_v5_base(
            connection
        )

        install_configuration_schema(connection)
        verify_configuration_schema(connection)
        from backend.database.operations_schema_v5 import (
            install_operations_schema,
            verify_operations_schema,
        )
        install_operations_schema(connection)
        verify_operations_schema(connection)

        from backend.database.approval_schema_v5 import (
            install_approval_schema,
            verify_approval_schema,
        )
        from backend.operations.approval_grants import (
            install_grant_schema,
            verify_grant_schema,
        )
        from backend.database.approval_debit_guard_v5 import (
            install_approval_debit_guard,
            verify_approval_debit_guard,
        )

        install_approval_schema(connection)
        verify_approval_schema(connection)

        install_grant_schema(connection)
        verify_grant_schema(connection)

        install_approval_debit_guard(connection)
        verify_approval_debit_guard(connection)

        from backend.database.approval_legacy_guard_v5 import (
            install_approval_legacy_guard,
            verify_approval_legacy_guard,
        )
        install_approval_legacy_guard(connection)
        verify_approval_legacy_guard(connection)

        from backend.database.maintenance_schema_v5 import install_maintenance_schema
        install_maintenance_schema(connection)

        current_chain = verify_unified_v5(connection)

        if current_chain != previous_chain:
            raise UnifiedMigrationError(
                "Configuration installation changed audit chain"
            )

        connection.execute(
            "RELEASE SAVEPOINT ax_configuration_startup"
        )

        return current_chain

    except BaseException:
        connection.execute(
            "ROLLBACK TO SAVEPOINT ax_configuration_startup"
        )

        connection.execute(
            "RELEASE SAVEPOINT ax_configuration_startup"
        )

        raise
