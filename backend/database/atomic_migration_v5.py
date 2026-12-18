from dataclasses import dataclass
from datetime import datetime

from backend.database.migration_v5 import (
    require_v4_source,
    install_v5_candidate_schema,
    verify_database_integrity,
)

from backend.database.transfer_completion import (
    complete_legacy_transfer,
    verify_transfer_completion,
)

from backend.database.legacy_write_freeze import (
    install_legacy_write_freeze,
    verify_legacy_freeze,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
    verify_schema_fingerprint,
)

from backend.permissions.reference_integrity import (
    verify_permission_references,
)

from backend.permissions.record_identity import (
    verify_record_identity_registry,
)


ATOMIC_MIGRATION_VERSION = "1.0.0"

SOURCE_SCHEMA_VERSION = 4
CANDIDATE_SCHEMA_VERSION = 5


class AtomicMigrationError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class AtomicMigrationResult:

    source_version: int
    candidate_version: int

    source_schema_sha256: str
    installed_schema_sha256: str
    transferred_schema_sha256: str
    final_schema_sha256: str

    transferred_permissions: int

    schema_published: bool = False


def prepare_atomic_v5_candidate(
    connection,
    *,
    expected_source_schema_sha256: str,
    now: datetime | None = None,
) -> AtomicMigrationResult:
    """
    Prepare the V5 candidate inside a caller-owned transaction.

    This function does not commit, publish schema version 5,
    modify production routes or perform filesystem operations.

    The caller must use an isolated migration environment.
    """

    require_v4_source(connection)

    connection.execute(
        "SAVEPOINT aeronex_atomic_v5_candidate"
    )

    try:

        # Acquire write intent before inspecting the source.
        connection.execute(
            "UPDATE main.records SET id=id WHERE 0"
        )

        require_v4_source(connection)

        verify_schema_fingerprint(
            connection,
            expected_source_schema_sha256,
        )

        source_sha256 = schema_fingerprint(connection)

        if source_sha256 != expected_source_schema_sha256:

            raise AtomicMigrationError(
                "Source schema fingerprint mismatch"
            )

        installed_sha256 = install_v5_candidate_schema(
            connection
        )

        transferred_count, transferred_sha256 = (
            complete_legacy_transfer(
                connection,
                expected_schema_sha256=installed_sha256,
                now=now,
            )
        )

        final_sha256 = install_legacy_write_freeze(
            connection,
            expected_schema_sha256=transferred_sha256,
        )

        verify_transfer_completion(
            connection,
            expected_schema_sha256=final_sha256,
        )

        verify_legacy_freeze(
            connection,
            expected_schema_sha256=final_sha256,
        )

        verify_record_identity_registry(connection)
        verify_permission_references(connection)
        verify_database_integrity(connection)

        verify_schema_fingerprint(
            connection,
            final_sha256,
        )

        if schema_fingerprint(connection) != final_sha256:

            raise AtomicMigrationError(
                "Final schema fingerprint mismatch"
            )

        actual_version = connection.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0]

        if actual_version != SOURCE_SCHEMA_VERSION:

            raise AtomicMigrationError(
                "Unexpected schema publication"
            )

        result = AtomicMigrationResult(
            source_version=SOURCE_SCHEMA_VERSION,
            candidate_version=CANDIDATE_SCHEMA_VERSION,
            source_schema_sha256=source_sha256,
            installed_schema_sha256=installed_sha256,
            transferred_schema_sha256=transferred_sha256,
            final_schema_sha256=final_sha256,
            transferred_permissions=transferred_count,
        )

        connection.execute(
            "RELEASE SAVEPOINT aeronex_atomic_v5_candidate"
        )

        return result

    except BaseException:

        connection.execute(
            "ROLLBACK TO SAVEPOINT aeronex_atomic_v5_candidate"
        )

        connection.execute(
            "RELEASE SAVEPOINT aeronex_atomic_v5_candidate"
        )

        raise
