import hashlib
import hmac
import json
import re
import tempfile

from pathlib import Path
from datetime import datetime, timedelta
from dataclasses import dataclass
from contextlib import closing

from backend.database.provider import sqlite3
from backend.database.migration_v5 import verify_database_integrity
from backend.permissions.schema_fingerprint import schema_fingerprint


RECOVERY_VERIFICATION_VERSION = "1.0.0"
MAX_MANIFEST_SIZE = 65536

MANIFEST_FIELDS = frozenset({
    "format_version",
    "engine_version",
    "created_at",
    "database",
    "schema_version",
    "size",
    "sha256",
    "integrity_check",
    "foreign_key_violations",
})


class RecoveryVerificationError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class VerifiedBackup:
    database_name: str
    schema_version: int
    size: int
    sha256: str
    schema_sha256: str
    created_at: str
    trusted_digest_verified: bool
    trusted_schema_verified: bool


def require(condition, message):
    if not condition:
        raise RecoveryVerificationError(message)


def valid_digest(value):
    return (
        type(value) is str
        and re.fullmatch(r"[0-9a-f]{64}", value) is not None
    )


def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        require(
            key not in result,
            "Duplicate manifest key",
        )
        result[key] = value

    return result


def reject_constant(value):
    raise RecoveryVerificationError(
        "Invalid JSON constant"
    )


def load_manifest(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_MANIFEST_SIZE + 1)

    require(
        0 < len(data) <= MAX_MANIFEST_SIZE,
        "Invalid manifest size",
    )

    try:
        manifest = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )

    except (ValueError, UnicodeError) as exc:
        raise RecoveryVerificationError(
            "Invalid manifest JSON"
        ) from exc

    require(
        type(manifest) is dict,
        "Manifest must be an object",
    )

    require(
        set(manifest) == MANIFEST_FIELDS,
        "Invalid manifest fields",
    )

    return manifest


def validate_manifest(
    manifest,
    database_name,
    expected_version,
):
    require(
        type(expected_version) is int
        and expected_version >= 0,
        "Invalid expected schema version",
    )

    require(
        type(manifest["format_version"]) is int
        and manifest["format_version"] == 1,
        "Unsupported manifest format",
    )

    require(
        type(manifest["engine_version"]) is str
        and manifest["engine_version"] == "2.0.0",
        "Unsupported backup engine version",
    )

    require(
        type(manifest["database"]) is str
        and manifest["database"] == database_name,
        "Backup filename mismatch",
    )

    require(
        type(manifest["schema_version"]) is int
        and manifest["schema_version"] == expected_version,
        "Manifest schema version mismatch",
    )

    require(
        type(manifest["size"]) is int
        and manifest["size"] > 0,
        "Invalid backup size",
    )

    require(
        valid_digest(manifest["sha256"]),
        "Invalid backup digest",
    )

    require(
        type(manifest["integrity_check"]) is str
        and manifest["integrity_check"] == "ok",
        "Invalid integrity declaration",
    )

    require(
        type(manifest["foreign_key_violations"]) is int
        and manifest["foreign_key_violations"] == 0,
        "Invalid foreign key declaration",
    )

    stamp = manifest["created_at"]

    require(
        type(stamp) is str,
        "Invalid creation timestamp",
    )

    try:
        parsed = datetime.fromisoformat(stamp)

    except ValueError as exc:
        raise RecoveryVerificationError(
            "Invalid creation timestamp"
        ) from exc

    require(
        parsed.tzinfo is not None
        and parsed.utcoffset() == timedelta(0)
        and parsed.isoformat() == stamp,
        "Creation timestamp must be canonical UTC",
    )


def verify_backup(
    backup_path,
    *,
    expected_version=4,
    trusted_sha256=None,
    trusted_schema_sha256=None,
):
    try:
        return _verify_backup(
            backup_path,
            expected_version=expected_version,
            trusted_sha256=trusted_sha256,
            trusted_schema_sha256=trusted_schema_sha256,
        )

    except RecoveryVerificationError:
        raise

    except Exception as exc:
        raise RecoveryVerificationError(
            "Backup verification failed"
        ) from exc


def _verify_backup(
    backup_path,
    *,
    expected_version,
    trusted_sha256,
    trusted_schema_sha256,
):
    backup = Path(backup_path)

    require(
        backup.suffix == ".db",
        "Invalid backup extension",
    )

    require(
        backup.is_file()
        and not backup.is_symlink(),
        "Backup missing or invalid",
    )

    manifest_path = backup.with_suffix(".json")

    require(
        manifest_path.is_file()
        and not manifest_path.is_symlink(),
        "Manifest missing or invalid",
    )

    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(backup) + suffix)

        require(
            not sidecar.exists()
            and not sidecar.is_symlink(),
            "Unexpected backup sidecar",
        )

    for value in (
        trusted_sha256,
        trusted_schema_sha256,
    ):
        require(
            value is None or valid_digest(value),
            "Invalid trusted reference",
        )

    manifest = load_manifest(manifest_path)

    validate_manifest(
        manifest,
        backup.name,
        expected_version,
    )

    with tempfile.TemporaryDirectory(
        prefix="aeronex_recovery_verify_"
    ) as folder:

        copied = Path(folder) / "verified.db"

        checksum = hashlib.sha256()
        total = 0

        with backup.open("rb") as source:
            with copied.open("xb") as destination:

                while True:
                    chunk = source.read(1024 * 1024)

                    if not chunk:
                        break

                    total += len(chunk)

                    require(
                        total <= manifest["size"],
                        "Backup size mismatch",
                    )

                    checksum.update(chunk)
                    destination.write(chunk)

        actual_digest = checksum.hexdigest()

        require(
            total == manifest["size"],
            "Backup size mismatch",
        )

        require(
            hmac.compare_digest(
                actual_digest,
                manifest["sha256"],
            ),
            "Backup SHA256 mismatch",
        )

        if trusted_sha256 is not None:
            require(
                hmac.compare_digest(
                    actual_digest,
                    trusted_sha256,
                ),
                "Trusted backup digest mismatch",
            )

        uri = copied.resolve().as_uri()
        uri += "?mode=ro&immutable=1"

        with closing(
            sqlite3.connect(uri, uri=True)
        ) as connection:

            connection.enable_load_extension(False)

            connection.execute(
                "PRAGMA trusted_schema=OFF"
            )

            connection.execute(
                "PRAGMA foreign_keys=ON"
            )

            connection.execute(
                "PRAGMA query_only=ON"
            )

            connection.execute("BEGIN")

            try:
                actual_version = connection.execute(
                    "PRAGMA main.user_version"
                ).fetchone()[0]

                require(
                    actual_version == expected_version,
                    "Database schema version mismatch",
                )

                verify_database_integrity(connection)

                actual_schema = schema_fingerprint(
                    connection
                )

                if trusted_schema_sha256 is not None:
                    require(
                        hmac.compare_digest(
                            actual_schema,
                            trusted_schema_sha256,
                        ),
                        "Trusted schema fingerprint mismatch",
                    )

            finally:
                connection.rollback()

    return VerifiedBackup(
        database_name=backup.name,
        schema_version=actual_version,
        size=total,
        sha256=actual_digest,
        schema_sha256=actual_schema,
        created_at=manifest["created_at"],
        trusted_digest_verified=(
            trusted_sha256 is not None
        ),
        trusted_schema_verified=(
            trusted_schema_sha256 is not None
        ),
    )
