import hashlib
import os

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from backend.database.provider import sqlite3

from backend.database.recovery_verification import (
    verify_backup,
)

from backend.database.atomic_migration_v5 import (
    AtomicMigrationResult,
    prepare_atomic_v5_candidate,
)

from backend.database.transactions import (
    write_transaction,
)

from backend.database.migration_v5 import (
    verify_database_integrity,
)

from backend.database.legacy_write_freeze import (
    verify_legacy_freeze,
)

from backend.database.transfer_completion import (
    verify_transfer_completion,
)

from backend.permissions.schema_fingerprint import (
    verify_schema_fingerprint,
)

from backend.permissions.reference_integrity import (
    verify_permission_references,
)


BACKUP_BOUND_MIGRATION_VERSION = "1.0.0"


class BackupBoundMigrationError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class BackupBoundMigrationResult:

    backup_path: Path
    candidate_path: Path

    backup_sha256: str
    candidate_sha256: str

    migration: AtomicMigrationResult


def validate_digest(value):

    if (
        type(value) is not str
        or len(value) != 64
        or any(ch not in "0123456789abcdef" for ch in value)
    ):

        raise BackupBoundMigrationError(
            "Trusted SHA256 digest required"
        )


def file_digest(path):

    digest = hashlib.sha256()

    with path.open("rb") as handle:

        for chunk in iter(
            lambda: handle.read(1024 * 1024),
            b"",
        ):

            digest.update(chunk)

    return digest.hexdigest()


def validate_paths(backup_path, candidate_path, workspace):

    backup = Path(backup_path)
    candidate = Path(candidate_path)
    workspace = Path(workspace)

    if not workspace.is_absolute():

        raise BackupBoundMigrationError(
            "Absolute workspace required"
        )

    if not workspace.is_dir() or workspace.is_symlink():

        raise BackupBoundMigrationError(
            "Invalid migration workspace"
        )

    workspace = workspace.resolve(strict=True)

    if not backup.is_absolute() or not candidate.is_absolute():

        raise BackupBoundMigrationError(
            "Absolute file paths required"
        )

    if backup.is_symlink() or not backup.is_file():

        raise BackupBoundMigrationError(
            "Invalid backup file"
        )

    backup = backup.resolve(strict=True)

    if candidate.is_symlink() or candidate.exists():

        raise BackupBoundMigrationError(
            "Candidate destination already exists"
        )

    if candidate.parent.resolve(strict=True) != workspace:

        raise BackupBoundMigrationError(
            "Candidate must be directly inside workspace"
        )

    candidate = workspace / candidate.name

    if candidate.suffix.lower() != ".db":

        raise BackupBoundMigrationError(
            "Candidate must use .db extension"
        )

    if backup == candidate:

        raise BackupBoundMigrationError(
            "Backup and candidate must be distinct"
        )

    for suffix in ("-wal", "-shm", "-journal"):

        sidecar = Path(str(candidate) + suffix)

        if sidecar.exists() or sidecar.is_symlink():

            raise BackupBoundMigrationError(
                "Candidate sidecar already exists"
            )

    return backup, candidate


def configure_connection(connection):

    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=15000")
    connection.execute("PRAGMA trusted_schema=OFF")

    connection.enable_load_extension(False)

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:

        raise BackupBoundMigrationError(
            "Foreign keys unavailable"
        )


def verify_committed_candidate(path, migration):

    uri = path.as_uri() + "?mode=ro"

    with closing(
        sqlite3.connect(uri, uri=True)
    ) as connection:

        configure_connection(connection)

        connection.execute("BEGIN")

        try:

            verify_schema_fingerprint(
                connection,
                migration.final_schema_sha256,
            )

            verify_database_integrity(connection)

            version = connection.execute(
                "PRAGMA main.user_version"
            ).fetchone()[0]

            if version != 4:

                raise BackupBoundMigrationError(
                    "Unexpected schema publication"
                )

            connection.rollback()

        except BaseException:

            if connection.in_transaction:

                connection.rollback()

            raise


def migrate_verified_backup(
    backup_path,
    candidate_path,
    *,
    workspace,
    trusted_backup_sha256,
    trusted_source_schema_sha256,
    now: datetime | None = None,
):

    """
    Create an offline V5 candidate from a verified V4 backup.

    Never modifies the source backup.

    The resulting candidate retains user_version=4 and must
    not be opened by the production application.
    """

    validate_digest(trusted_backup_sha256)
    validate_digest(trusted_source_schema_sha256)

    backup, candidate = validate_paths(
        backup_path,
        candidate_path,
        workspace,
    )

    verify_backup(
        backup,
        expected_version=4,
        trusted_sha256=trusted_backup_sha256,
        trusted_schema_sha256=trusted_source_schema_sha256,
    )

    with candidate.open("xb"):
        pass

    try:

        digest = hashlib.sha256()

        with backup.open("rb") as source:

            with candidate.open("wb") as target:

                for chunk in iter(
                    lambda: source.read(1024 * 1024),
                    b"",
                ):

                    digest.update(chunk)
                    target.write(chunk)

                target.flush()
                os.fsync(target.fileno())

        if digest.hexdigest() != trusted_backup_sha256:

            raise BackupBoundMigrationError(
                "Backup changed during candidate copy"
            )

        if file_digest(candidate) != trusted_backup_sha256:

            raise BackupBoundMigrationError(
                "Candidate copy checksum mismatch"
            )

        with closing(
            sqlite3.connect(str(candidate), timeout=15)
        ) as connection:

            configure_connection(connection)

            journal = connection.execute(
                "PRAGMA journal_mode=DELETE"
            ).fetchone()[0]

            if journal.lower() != "delete":

                raise BackupBoundMigrationError(
                    "Candidate journal mode unavailable"
                )

            connection.execute("PRAGMA synchronous=FULL")

            with write_transaction(connection):

                migration = prepare_atomic_v5_candidate(
                    connection,
                    expected_source_schema_sha256=(
                        trusted_source_schema_sha256
                    ),
                    now=now,
                )

                verify_transfer_completion(
                    connection,
                    expected_schema_sha256=(
                        migration.final_schema_sha256
                    ),
                )

                verify_legacy_freeze(
                    connection,
                    expected_schema_sha256=(
                        migration.final_schema_sha256
                    ),
                )

                verify_permission_references(connection)
                verify_database_integrity(connection)

        verify_committed_candidate(candidate, migration)

        if file_digest(backup) != trusted_backup_sha256:

            raise BackupBoundMigrationError(
                "Source backup changed during migration"
            )

        return BackupBoundMigrationResult(
            backup_path=backup,
            candidate_path=candidate,
            backup_sha256=trusted_backup_sha256,
            candidate_sha256=file_digest(candidate),
            migration=migration,
        )

    except BaseException:

        for suffix in ("-wal", "-shm", "-journal", ""):

            path = Path(str(candidate) + suffix)

            if path.exists():

                path.unlink()

        raise
