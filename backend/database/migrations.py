"""Transactional database migration engine."""

import hashlib
import json
import os
from backend.database.provider import sqlite3
import tempfile
import uuid

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from backend.database import runtime_safety
from backend.database.transactions import write_transaction

from backend.database.audit_integration_v5 import (
    migrate_v4_to_v5,
    verify_v5,
)


SCHEMA_VERSION = 4

MIGRATION_ENGINE_VERSION = "2.0.0"


class MigrationError(RuntimeError):
    """Database migration contract failure."""


class MigrationBackupError(MigrationError):
    """Migration backup verification failure."""


def _schema_version(connection):

    row = connection.execute(
        "PRAGMA main.user_version"
    ).fetchone()

    if (
        row is None
        or type(row[0]) is not int
        or row[0] < 0
    ):
        raise MigrationError(
            "Invalid database schema version"
        )

    return row[0]


def _check_supported_version(version):

    if version > SCHEMA_VERSION:
        raise MigrationError(
            "Database requires a newer AERONEX version"
        )


def _database_path(connection):

    for row in connection.execute(
        "PRAGMA database_list"
    ):

        if row[1] == "main":

            return (
                Path(row[2]).resolve()
                if row[2]
                else None
            )

    raise MigrationError(
        "Main database is unavailable"
    )


def _verify_integrity(connection):

    integrity = connection.execute(
        "PRAGMA main.integrity_check"
    ).fetchall()

    if (
        len(integrity) != 1
        or integrity[0][0] != "ok"
    ):
        raise MigrationError(
            "Database integrity check failed"
        )

    violations = connection.execute(
        "PRAGMA main.foreign_key_check"
    ).fetchall()

    if violations:
        raise MigrationError(
            "Foreign key integrity check failed"
        )


def _file_checksum(path):

    digest = hashlib.sha256()

    with path.open("rb") as stream:

        for chunk in iter(
            lambda: stream.read(1024 * 1024),
            b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def backup_database(connection):

    """Create and verify a migration recovery database.

    The source connection must not hold a write transaction.
    """

    if connection.in_transaction:
        raise MigrationBackupError(
            "Backup source must be idle"
        )

    folder = Path.home() / "Aeronex_Private_Backups"
    folder.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    token = uuid.uuid4().hex

    target = folder / (
        f"migration_{stamp}_{token}.db"
    )

    manifest_path = target.with_suffix(".json")

    temporary = None
    temporary_manifest = None

    published_database = False
    published_manifest = False

    try:

        expected_version = _schema_version(connection)

        descriptor, name = tempfile.mkstemp(
            prefix=".migration_",
            suffix=".db",
            dir=str(folder)
        )

        os.close(descriptor)
        temporary = Path(name)

        with closing(
            sqlite3.connect(str(temporary))
        ) as destination:

            destination.enable_load_extension(False)

            connection.backup(
                destination,
                name="main"
            )

            _verify_integrity(destination)

            if (
                _schema_version(destination)
                != expected_version
            ):
                raise MigrationBackupError(
                    "Backup schema version mismatch"
                )

        metadata = {
            "format_version": 1,
            "engine_version":
                MIGRATION_ENGINE_VERSION,
            "created_at":
                datetime.now(timezone.utc).isoformat(),
            "database": target.name,
            "schema_version": expected_version,
            "size": temporary.stat().st_size,
            "sha256": _file_checksum(temporary),
            "integrity_check": "ok",
            "foreign_key_violations": 0
        }

        descriptor, name = tempfile.mkstemp(
            prefix=".migration_",
            suffix=".json",
            dir=str(folder)
        )

        os.close(descriptor)
        temporary_manifest = Path(name)

        temporary_manifest.write_text(
            json.dumps(
                metadata,
                indent=2,
                sort_keys=True
            ),
            encoding="utf-8"
        )

        os.replace(temporary, target)
        published_database = True

        os.replace(
            temporary_manifest,
            manifest_path
        )
        published_manifest = True

        loaded = json.loads(
            manifest_path.read_text(
                encoding="utf-8"
            )
        )

        if (
            loaded != metadata
            or _file_checksum(target)
                != metadata["sha256"]
            or target.stat().st_size
                != metadata["size"]
        ):
            raise MigrationBackupError(
                "Backup manifest verification failed"
            )

        return target

    except BaseException:

        if published_manifest:
            manifest_path.unlink(missing_ok=True)

        if published_database:
            target.unlink(missing_ok=True)

        raise

    finally:

        if temporary is not None:

            temporary.unlink(missing_ok=True)

            for suffix in (
                "-journal",
                "-wal",
                "-shm"
            ):

                Path(
                    str(temporary) + suffix
                ).unlink(missing_ok=True)

        if temporary_manifest is not None:

            temporary_manifest.unlink(
                missing_ok=True
            )


def _apply_legacy_schema(connection):
    """Apply the existing V1-V4 schema definitions."""

    columns = {row[1] for row in connection.execute('PRAGMA table_info(users)')}
    if 'full_name' not in columns:
        connection.execute("ALTER TABLE users ADD COLUMN full_name TEXT NOT NULL DEFAULT ''")
    if 'department' not in columns:
        connection.execute("ALTER TABLE users ADD COLUMN department TEXT NOT NULL DEFAULT ''")
    if 'user_id' not in columns:
        connection.execute('ALTER TABLE users ADD COLUMN user_id TEXT')
    missing = connection.execute("SELECT name FROM users WHERE user_id IS NULL OR user_id=''").fetchall()
    for row in missing:
        connection.execute('UPDATE users SET user_id=? WHERE name=?', (str(uuid.uuid4()), row[0]))
    connection.execute('\n            CREATE UNIQUE INDEX IF NOT EXISTS\n            idx_users_user_id ON users(user_id)\n        ')
    connection.execute("\n            CREATE TRIGGER IF NOT EXISTS users_generate_id\n            AFTER INSERT ON users\n            WHEN NEW.user_id IS NULL OR NEW.user_id=''\n            BEGIN\n                UPDATE users SET user_id=lower(\n                    hex(randomblob(4)) || '-' ||\n                    hex(randomblob(2)) || '-4' ||\n                    substr(hex(randomblob(2)),2) || '-8' ||\n                    substr(hex(randomblob(2)),2) || '-' ||\n                    hex(randomblob(6))\n                )\n                WHERE name=NEW.name;\n            END\n        ")
    connection.execute("\n            CREATE TRIGGER IF NOT EXISTS users_protect_id\n            BEFORE UPDATE OF user_id ON users\n            WHEN OLD.user_id IS NOT NULL\n            AND OLD.user_id != ''\n            AND NEW.user_id IS NOT OLD.user_id\n            BEGIN\n                SELECT RAISE(ABORT, 'User ID is immutable');\n            END\n        ")
    connection.execute("\n            CREATE TABLE IF NOT EXISTS user_permissions (\n                id INTEGER PRIMARY KEY AUTOINCREMENT,\n                user_id TEXT NOT NULL,\n                scope TEXT NOT NULL\n                    CHECK(scope IN ('category','branch','record')),\n                target TEXT NOT NULL,\n                granted_by TEXT NOT NULL,\n                created_at TEXT NOT NULL\n                    DEFAULT CURRENT_TIMESTAMP,\n                UNIQUE(user_id,scope,target),\n                FOREIGN KEY(user_id)\n                    REFERENCES users(user_id) ON DELETE CASCADE,\n                FOREIGN KEY(granted_by)\n                    REFERENCES users(user_id)\n            )\n        ")
    connection.execute('\n            CREATE INDEX IF NOT EXISTS idx_permissions_user\n            ON user_permissions(user_id)\n        ')
    connection.execute("\n            CREATE TRIGGER IF NOT EXISTS\n            permissions_cleanup_record\n            AFTER DELETE ON records\n            BEGIN\n                DELETE FROM user_permissions\n                WHERE scope='record'\n                AND target=CAST(OLD.id AS TEXT);\n\n                DELETE FROM user_permissions\n                WHERE scope='branch'\n                AND target=OLD.code\n                AND OLD.kind='topic';\n            END\n        ")
    connection.execute("\n            CREATE TABLE IF NOT EXISTS audit_logs (\n                event_id TEXT PRIMARY KEY NOT NULL,\n                timestamp TEXT NOT NULL DEFAULT (\n                    strftime('%Y-%m-%dT%H:%M:%fZ','now')\n                ),\n                user_id TEXT,\n                username TEXT NOT NULL DEFAULT '',\n                role TEXT NOT NULL DEFAULT '',\n                module TEXT NOT NULL,\n                action TEXT NOT NULL,\n                target_type TEXT NOT NULL DEFAULT '',\n                target_id TEXT NOT NULL DEFAULT '',\n                old_value TEXT,\n                new_value TEXT,\n                result TEXT NOT NULL CHECK (\n                    result IN (\n                        'success',\n                        'failed',\n                        'denied'\n                    )\n                ),\n                details TEXT NOT NULL DEFAULT ''\n            )\n        ")
    connection.execute('\n            CREATE INDEX IF NOT EXISTS idx_audit_timestamp\n            ON audit_logs(timestamp)\n        ')
    connection.execute('\n            CREATE INDEX IF NOT EXISTS idx_audit_user\n            ON audit_logs(user_id)\n        ')
    connection.execute('\n            CREATE INDEX IF NOT EXISTS idx_audit_action\n            ON audit_logs(module, action)\n        ')
    connection.execute("\n            CREATE TRIGGER IF NOT EXISTS audit_no_update\n            BEFORE UPDATE ON audit_logs\n            BEGIN\n                SELECT RAISE(\n                    ABORT,\n                    'Audit records cannot be modified'\n                );\n            END\n        ")
    connection.execute("\n            CREATE TRIGGER IF NOT EXISTS audit_no_delete\n            BEFORE DELETE ON audit_logs\n            BEGIN\n                SELECT RAISE(\n                    ABORT,\n                    'Audit records cannot be deleted'\n                );\n            END\n        ")
    connection.execute('CREATE TABLE IF NOT EXISTS s1000d_modules (\n    id TEXT PRIMARY KEY NOT NULL,\n    dmc TEXT NOT NULL UNIQUE,\n    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP\n)')
    connection.execute("CREATE TABLE IF NOT EXISTS s1000d_revisions (\n    id TEXT PRIMARY KEY NOT NULL,\n    module_id TEXT NOT NULL,\n    issue_number TEXT NOT NULL,\n    in_work TEXT NOT NULL DEFAULT '00',\n    language TEXT NOT NULL,\n    country TEXT NOT NULL,\n    title TEXT NOT NULL,\n    schema_name TEXT NOT NULL DEFAULT '',\n    standard_issue TEXT NOT NULL DEFAULT '',\n    issue_date TEXT,\n    xml_content BLOB NOT NULL,\n    checksum TEXT NOT NULL,\n    status TEXT NOT NULL DEFAULT 'draft'\n        CHECK(status IN ('draft','released','obsolete')),\n    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    UNIQUE(module_id,issue_number,in_work,language,country),\n    FOREIGN KEY(module_id)\n        REFERENCES s1000d_modules(id)\n)")
    connection.execute('CREATE TABLE IF NOT EXISTS s1000d_applicability (\n    id TEXT PRIMARY KEY NOT NULL,\n    revision_id TEXT NOT NULL,\n    applicability_code TEXT NOT NULL,\n    expression TEXT NOT NULL,\n    FOREIGN KEY(revision_id)\n        REFERENCES s1000d_revisions(id)\n)')
    connection.execute('CREATE TABLE IF NOT EXISTS s1000d_references (\n    id TEXT PRIMARY KEY NOT NULL,\n    revision_id TEXT NOT NULL,\n    reference_type TEXT NOT NULL,\n    target_code TEXT NOT NULL,\n    FOREIGN KEY(revision_id)\n        REFERENCES s1000d_revisions(id)\n)')
    connection.execute("CREATE TABLE IF NOT EXISTS s1000d_publications (\n    id TEXT PRIMARY KEY NOT NULL,\n    pmc TEXT NOT NULL,\n    title TEXT NOT NULL,\n    issue_number TEXT NOT NULL,\n    in_work TEXT NOT NULL DEFAULT '00',\n    language TEXT NOT NULL,\n    country TEXT NOT NULL,\n    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    UNIQUE(pmc,issue_number,in_work,language,country)\n)")
    connection.execute('CREATE TABLE IF NOT EXISTS s1000d_publication_items (\n    id TEXT PRIMARY KEY NOT NULL,\n    publication_id TEXT NOT NULL,\n    revision_id TEXT NOT NULL,\n    position INTEGER NOT NULL CHECK(position >= 0),\n    UNIQUE(publication_id,position),\n    FOREIGN KEY(publication_id)\n        REFERENCES s1000d_publications(id),\n    FOREIGN KEY(revision_id)\n        REFERENCES s1000d_revisions(id)\n)')
    connection.execute('CREATE TABLE IF NOT EXISTS s1000d_media (\n    id TEXT PRIMARY KEY NOT NULL,\n    icn TEXT NOT NULL UNIQUE,\n    filename TEXT NOT NULL,\n    stored TEXT NOT NULL,\n    checksum TEXT NOT NULL,\n    mime_type TEXT NOT NULL,\n    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP\n)')
    connection.execute("CREATE TABLE IF NOT EXISTS s1000d_validation (\n    id TEXT PRIMARY KEY NOT NULL,\n    revision_id TEXT NOT NULL,\n    validation_type TEXT NOT NULL,\n    result TEXT NOT NULL\n        CHECK(result IN ('passed','failed','warning')),\n    message TEXT NOT NULL DEFAULT '',\n    validated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    FOREIGN KEY(revision_id)\n        REFERENCES s1000d_revisions(id)\n)")
    connection.execute('CREATE INDEX IF NOT EXISTS idx_s1000d_revision_module\nON s1000d_revisions(module_id)')
    connection.execute('CREATE INDEX IF NOT EXISTS idx_s1000d_applicability\nON s1000d_applicability(revision_id)')
    connection.execute('CREATE INDEX IF NOT EXISTS idx_s1000d_references\nON s1000d_references(revision_id)')
    connection.execute('CREATE INDEX IF NOT EXISTS idx_s1000d_validation\nON s1000d_validation(revision_id)')
    validation_columns = {row[1] for row in connection.execute('PRAGMA table_info(s1000d_validation)')}
    new_columns = {'standard_issue': "TEXT NOT NULL DEFAULT ''", 'schema_name': "TEXT NOT NULL DEFAULT ''", 'schema_checksum': "TEXT NOT NULL DEFAULT ''", 'schema_bundle_checksum': "TEXT NOT NULL DEFAULT ''", 'document_checksum': "TEXT NOT NULL DEFAULT ''", 'engine_version': "TEXT NOT NULL DEFAULT ''", 'error_details': "TEXT NOT NULL DEFAULT '[]'", 'validated_by': 'TEXT REFERENCES users(user_id)'}
    for (column, definition) in new_columns.items():
        if column not in validation_columns:
            connection.execute(f'ALTER TABLE s1000d_validation ADD COLUMN {column} {definition}')
    connection.execute('\n            CREATE INDEX IF NOT EXISTS\n            idx_s1000d_validation_history\n            ON s1000d_validation(\n                revision_id,\n                validation_type,\n                validated_at\n            )\n        ')
    connection.execute('\n            CREATE INDEX IF NOT EXISTS\n            idx_s1000d_validation_checksum\n            ON s1000d_validation(document_checksum)\n        ')
    connection.execute('\n            CREATE INDEX IF NOT EXISTS\n            idx_s1000d_validation_actor\n            ON s1000d_validation(validated_by)\n        ')


def migrate(connection, *, target_version=SCHEMA_VERSION, unified=False):

    """Upgrade the database using a verified recovery point."""

    runtime_safety.require_writable_state(
        connection
    )

    if type(target_version) is not int or target_version not in (4, 5):
        raise MigrationError("Unsupported migration target")

    if type(unified) is not bool:
        raise MigrationError("Invalid unified migration option")

    if unified and target_version != 5:
        raise MigrationError("Unified migration requires V5")

    version = _schema_version(connection)

    if version > target_version:
        raise MigrationError(
            "Database requires a newer AERONEX version"
        )

    if version == target_version and not unified:
        if version == 5:
            with write_transaction(connection):
                verify_v5(connection)
        return

    database_path = _database_path(connection)

    journal_mode = connection.execute(
        "PRAGMA main.journal_mode"
    ).fetchone()[0]

    if str(journal_mode).lower() == "wal":
        runtime_safety.require_wal_runtime()

    foreign_keys = connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()

    if foreign_keys is None or foreign_keys[0] != 1:
        raise MigrationError(
            "Migration requires foreign key enforcement"
        )

    backup = None

    # Private in-memory databases have no separate
    # file-backed connection for a locked backup.
    if database_path is None:

        _verify_integrity(connection)
        backup = backup_database(connection)

    with write_transaction(connection):

        locked_version = _schema_version(connection)

        if locked_version > target_version:
            raise MigrationError(
                "Database requires a newer AERONEX version"
            )

        if locked_version == target_version and not unified:
            if locked_version == 5:
                verify_v5(connection)
            return

        _verify_integrity(connection)

        if database_path is not None:

            # BEGIN IMMEDIATE prevents competing writers.
            # The separate source reads committed data
            # before any migration DDL is executed.
            with closing(
                sqlite3.connect(
                    database_path.as_uri() + "?mode=ro",
                    uri=True,
                    timeout=15
                )
            ) as source:

                source.enable_load_extension(False)

                source.execute(
                    "PRAGMA query_only=ON"
                )

                if (
                    _schema_version(source)
                    != locked_version
                ):
                    raise MigrationError(
                        "Backup source version mismatch"
                    )

                backup = backup_database(source)

        elif locked_version != version:

            raise MigrationError(
                "In-memory schema changed before migration"
            )

        print("Database backup:", backup)

        if locked_version < 4:
            _apply_legacy_schema(connection)
            connection.execute(
                "PRAGMA main.user_version=4"
            )

        _verify_integrity(connection)

        if unified:
            from backend.database.unified_migration_v5 import (
                migrate_unified_v5,
            )
            migrate_unified_v5(connection)
        elif target_version == 5:
            migrate_v4_to_v5(connection)

        _verify_integrity(connection)

        if (
            _schema_version(connection)
            != target_version
        ):
            raise MigrationError(
                "Schema version update failed"
            )

    print("Database migration completed.")
    print("Schema version:", target_version)
