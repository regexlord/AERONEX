'''Candidate V5 schema installer.

Not connected to application startup.
Does not transfer legacy permissions or publish V5.
'''

from backend.permissions.department_repository import (
    require_write_context,
    install_department_schema,
)
from backend.permissions.identity_lifecycle import (
    install_user_identity_protection,
)
from backend.permissions.department_association import (
    install_department_association_schema,
)
from backend.permissions.department_constraints import (
    install_department_constraints,
)
from backend.permissions.record_identity import (
    install_record_identity_protection,
)
from backend.permissions.branch_attributes import (
    install_branch_attribute_protection,
)
from backend.permissions.permission_renewal import (
    install_renewal_permission_schema,
)
from backend.permissions.branch_binding import (
    install_branch_binding_schema,
)
from backend.permissions.metadata_constraints import (
    install_metadata_constraints,
)
from backend.permissions.target_constraints import (
    install_target_constraints,
)
from backend.permissions.permission_indexes import (
    install_permission_indexes,
)
from backend.permissions.reference_integrity import (
    verify_permission_references,
)
from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

SOURCE_SCHEMA_VERSION = 4
CANDIDATE_SCHEMA_VERSION = 5
V5_INSTALLER_VERSION = "1.0.0"


class V5SchemaError(RuntimeError):
    '''Candidate V5 schema installation failure.'''


INSTALLERS = (
    install_user_identity_protection,
    install_department_schema,
    install_department_association_schema,
    install_department_constraints,
    install_record_identity_protection,
    install_branch_attribute_protection,
    install_renewal_permission_schema,
    install_branch_binding_schema,
    install_metadata_constraints,
    install_target_constraints,
    install_permission_indexes,
)


def verify_database_integrity(connection):
    rows = connection.execute(
        "PRAGMA main.integrity_check"
    ).fetchall()

    if len(rows) != 1 or rows[0][0] != "ok":
        raise V5SchemaError("Database integrity failure")

    if connection.execute(
        "PRAGMA main.foreign_key_check"
    ).fetchall():
        raise V5SchemaError("Foreign key integrity failure")


def require_v4_source(connection):
    require_write_context(connection)

    version = connection.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0]

    if version != SOURCE_SCHEMA_VERSION:
        raise V5SchemaError("Expected V4 source database")

    databases = connection.execute(
        "PRAGMA database_list"
    ).fetchall()

    if any(
        row[1] not in ("main", "temp")
        for row in databases
    ):
        raise V5SchemaError("Attached databases not supported")

    if connection.execute(
        "SELECT 1 FROM temp.sqlite_master LIMIT 1"
    ).fetchone():
        raise V5SchemaError("Temporary schema objects not supported")

    required = {
        "users",
        "records",
        "user_permissions",
        "audit_logs",
        "s1000d_modules",
        "s1000d_revisions",
        "s1000d_validation",
    }

    existing = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM main.sqlite_master "
            "WHERE type='table'"
        )
    }

    if not required.issubset(existing):
        raise V5SchemaError("Incomplete V4 source schema")

    candidate_tables = {
        "departments",
        "department_permissions",
        "individual_permissions_v2",
        "user_identity_registry",
        "record_identity_registry",
    }

    if existing.intersection(candidate_tables):
        raise V5SchemaError("Candidate schema already exists")

    verify_database_integrity(connection)


def install_v5_candidate_schema(connection):
    '''Install candidate structures inside a caller-owned transaction.

    The caller remains responsible for commit or rollback.
    Schema version stays at V4 until migration finalization.
    '''
    require_v4_source(connection)

    connection.execute(
        "SAVEPOINT aeronex_v5_candidate"
    )

    try:
        for installer in INSTALLERS:
            installer(connection)

        verify_permission_references(connection)
        verify_database_integrity(connection)

        version = connection.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0]

        if version != SOURCE_SCHEMA_VERSION:
            raise V5SchemaError(
                "Unexpected schema version publication"
            )

        fingerprint = schema_fingerprint(connection)

        connection.execute(
            "RELEASE SAVEPOINT aeronex_v5_candidate"
        )

        return fingerprint

    except BaseException:
        connection.execute(
            "ROLLBACK TO SAVEPOINT aeronex_v5_candidate"
        )

        connection.execute(
            "RELEASE SAVEPOINT aeronex_v5_candidate"
        )

        raise
