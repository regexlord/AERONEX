import hashlib
import json

from pathlib import Path
from contextlib import closing
from dataclasses import FrozenInstanceError

import pytest

from backend.database.provider import sqlite3
from backend.database.migrations import backup_database

from backend.database.recovery_verification import (
    RecoveryVerificationError,
    VerifiedBackup,
    verify_backup,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

from test_migration_v5_schema import v4


pytestmark = pytest.mark.security


def sha(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def write_manifest(path, value):
    path.write_text(
        json.dumps(value),
        encoding="utf-8",
    )


@pytest.fixture
def recovery(v4, tmp_path, monkeypatch):

    home = tmp_path / "home"
    home.mkdir()

    monkeypatch.setattr(
        Path,
        "home",
        lambda: home,
    )

    v4.commit()
    v4.execute("BEGIN")

    try:
        expected_schema = schema_fingerprint(v4)

    finally:
        v4.rollback()

    backup = Path(backup_database(v4))
    manifest = backup.with_suffix(".json")

    assert backup.is_relative_to(home)

    return (
        backup,
        manifest,
        sha(backup),
        expected_schema,
    )


def test_valid_backup(recovery):

    backup, manifest, digest, schema = recovery

    before = (
        backup.read_bytes(),
        manifest.read_bytes(),
    )

    result = verify_backup(
        backup,
        trusted_sha256=digest,
        trusted_schema_sha256=schema,
    )

    assert isinstance(result, VerifiedBackup)
    assert result.schema_version == 4
    assert result.sha256 == digest
    assert result.schema_sha256 == schema
    assert result.size == backup.stat().st_size
    assert result.database_name == backup.name
    assert result.trusted_digest_verified
    assert result.trusted_schema_verified

    assert before == (
        backup.read_bytes(),
        manifest.read_bytes(),
    )

    with pytest.raises(FrozenInstanceError):
        result.size = 0


def test_untrusted_backup_is_not_claimed_trusted(
    recovery,
):
    result = verify_backup(recovery[0])

    assert result.trusted_digest_verified is False
    assert result.trusted_schema_verified is False


@pytest.mark.parametrize(
    "field,value",
    [
        ("format_version", True),
        ("format_version", 2),
        ("engine_version", "unknown"),
        ("engine_version", 2),
        ("database", "../wrong.db"),
        ("database", "other.db"),
        ("database", None),
        ("schema_version", 5),
        ("schema_version", 4.0),
        ("size", True),
        ("size", 0),
        ("size", -1),
        ("size", "200704"),
        ("sha256", "invalid"),
        ("sha256", "A" * 64),
        ("sha256", "0" * 64),
        ("integrity_check", "failed"),
        ("integrity_check", True),
        ("foreign_key_violations", 1),
        ("foreign_key_violations", False),
        ("created_at", None),
        ("created_at", "invalid"),
        ("created_at", "2026-12-02T00:00:00"),
        (
            "created_at",
            "2026-12-02T03:00:00+03:00",
        ),
    ],
)
def test_invalid_manifest_field(
    recovery,
    field,
    value,
):
    backup, manifest, _, _ = recovery

    data = json.loads(
        manifest.read_text(encoding="utf-8")
    )

    data[field] = value
    write_manifest(manifest, data)

    with pytest.raises(RecoveryVerificationError):
        verify_backup(backup)


@pytest.mark.parametrize(
    "field",
    [
        "format_version",
        "engine_version",
        "database",
        "schema_version",
        "size",
        "sha256",
        "integrity_check",
        "foreign_key_violations",
        "created_at",
    ],
)
def test_missing_manifest_field(
    recovery,
    field,
):
    backup, manifest, _, _ = recovery

    data = json.loads(
        manifest.read_text(encoding="utf-8")
    )

    del data[field]
    write_manifest(manifest, data)

    with pytest.raises(RecoveryVerificationError):
        verify_backup(backup)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "{",
        "[]",
        "null",
        '{"size":1,"size":2}',
        '{"size":NaN}',
        '{"size":Infinity}',
        " " * 65537,
    ],
)
def test_invalid_json(recovery, content):

    backup, manifest, _, _ = recovery

    manifest.write_text(
        content,
        encoding="utf-8",
    )

    with pytest.raises(RecoveryVerificationError):
        verify_backup(backup)


def test_unknown_manifest_field(recovery):

    backup, manifest, _, _ = recovery

    data = json.loads(
        manifest.read_text(encoding="utf-8")
    )

    data["unknown"] = True
    write_manifest(manifest, data)

    with pytest.raises(RecoveryVerificationError):
        verify_backup(backup)


@pytest.mark.parametrize(
    "mode",
    ["missing", "truncated", "modified"],
)
def test_invalid_backup_file(recovery, mode):

    backup = recovery[0]

    if mode == "missing":
        backup.unlink()

    elif mode == "truncated":
        content = backup.read_bytes()
        backup.write_bytes(content[:100])

    else:
        content = bytearray(
            backup.read_bytes()
        )

        content[len(content) // 2] ^= 255
        backup.write_bytes(content)

    with pytest.raises(RecoveryVerificationError):
        verify_backup(backup)


def test_missing_manifest(recovery):

    backup, manifest, _, _ = recovery

    manifest.unlink()

    with pytest.raises(RecoveryVerificationError):
        verify_backup(backup)


@pytest.mark.parametrize(
    "suffix",
    ["-wal", "-shm", "-journal"],
)
def test_unexpected_sidecar(recovery, suffix):

    backup = recovery[0]

    Path(str(backup) + suffix).write_bytes(
        b"unexpected"
    )

    with pytest.raises(RecoveryVerificationError):
        verify_backup(backup)


@pytest.mark.parametrize(
    "field,value",
    [
        ("trusted_sha256", "0" * 64),
        ("trusted_sha256", "invalid"),
        ("trusted_sha256", True),
        ("trusted_schema_sha256", "0" * 64),
        ("trusted_schema_sha256", "invalid"),
        ("trusted_schema_sha256", True),
        ("expected_version", True),
        ("expected_version", 5),
    ],
)
def test_invalid_trusted_reference(
    recovery,
    field,
    value,
):
    with pytest.raises(RecoveryVerificationError):
        verify_backup(
            recovery[0],
            **{field: value},
        )


def refresh_manifest(backup, manifest):

    data = json.loads(
        manifest.read_text(encoding="utf-8")
    )

    data["size"] = backup.stat().st_size
    data["sha256"] = sha(backup)

    write_manifest(manifest, data)


def test_coordinated_tampering(recovery):

    backup, manifest, trusted, schema = recovery

    with closing(
        sqlite3.connect(str(backup))
    ) as connection:

        cursor = connection.execute(
            "UPDATE records "
            "SET title=? WHERE id=2",
            ("Synthetic tampering",),
        )

        assert cursor.rowcount == 1

        connection.commit()

    refresh_manifest(backup, manifest)

    result = verify_backup(backup)

    assert not result.trusted_digest_verified

    with pytest.raises(
        RecoveryVerificationError,
        match="Trusted backup digest mismatch",
    ):
        verify_backup(
            backup,
            trusted_sha256=trusted,
        )


def test_schema_tampering(recovery):

    backup, manifest, _, schema = recovery

    with closing(
        sqlite3.connect(str(backup))
    ) as connection:

        connection.execute(
            "CREATE TABLE unexpected_table("
            "id INTEGER)"
        )

        connection.commit()

    refresh_manifest(backup, manifest)

    with pytest.raises(
        RecoveryVerificationError,
        match="Trusted schema fingerprint mismatch",
    ):
        verify_backup(
            backup,
            trusted_schema_sha256=schema,
        )


def test_actual_version_mismatch(recovery):

    backup, manifest, _, _ = recovery

    with closing(
        sqlite3.connect(str(backup))
    ) as connection:

        connection.execute(
            "PRAGMA user_version=5"
        )

        connection.commit()

    refresh_manifest(backup, manifest)

    with pytest.raises(
        RecoveryVerificationError,
        match="Database schema version mismatch",
    ):
        verify_backup(backup)


def test_corrupted_sqlite_with_matching_manifest(
    recovery,
):
    backup, manifest, _, _ = recovery

    content = bytearray(
        backup.read_bytes()
    )

    content[:16] = b"X" * 16
    backup.write_bytes(content)

    refresh_manifest(backup, manifest)

    with pytest.raises(RecoveryVerificationError):
        verify_backup(backup)


def test_foreign_key_corruption(recovery):

    backup, manifest, _, _ = recovery

    with closing(
        sqlite3.connect(str(backup))
    ) as connection:

        connection.execute(
            "PRAGMA foreign_keys=OFF"
        )

        cursor = connection.execute(
            "UPDATE user_permissions "
            "SET granted_by=?",
            (
                "00000000-0000-4000-8000-000000000001",
            ),
        )

        assert cursor.rowcount > 0

        connection.commit()

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    refresh_manifest(backup, manifest)

    with pytest.raises(RecoveryVerificationError):
        verify_backup(backup)
