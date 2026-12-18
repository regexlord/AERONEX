import dataclasses
import hashlib

from contextlib import closing
from pathlib import Path

import pytest

from backend.database.provider import sqlite3

from backend.database.migrations import (
    backup_database,
)

from backend.database import backup_bound_migration as engine

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

from backend.permissions.database_authorization_v3 import (
    authorize_record_v3,
)

from backend.database.legacy_write_freeze import (
    verify_legacy_freeze,
)

from backend.database.transfer_completion import (
    verify_transfer_completion,
)

from test_migration_v5_schema import v4

from test_atomic_migration_v5 import (
    source,
    database_state,
    NOW,
)


@pytest.fixture
def prepared_backup(source, tmp_path, monkeypatch):

    c, admin, limited, empty = source

    c.commit()

    private_home = tmp_path / "private_home"
    private_home.mkdir()

    monkeypatch.setattr(
        Path,
        "home",
        classmethod(lambda cls: private_home),
    )

    backup = Path(
        backup_database(c)
    ).resolve()

    # REVISION 2:
    # Fingerprint verification requires an active transaction.

    c.execute("BEGIN IMMEDIATE")

    fingerprint = schema_fingerprint(c)

    checksum = hashlib.sha256(
        backup.read_bytes()
    ).hexdigest()

    workspace = tmp_path / "workspace"
    workspace.mkdir()

    backup_inventory = {
        path: path.read_bytes()
        for path in backup.parent.iterdir()
        if path.is_file()
    }

    return {
        "connection": c,
        "admin": admin,
        "limited": limited,
        "empty": empty,
        "backup": backup,
        "fingerprint": fingerprint,
        "checksum": checksum,
        "workspace": workspace,
        "candidate": workspace / "candidate.db",
        "backup_inventory": backup_inventory,
        "source_state": database_state(c),
    }


def migrate(data, **overrides):

    arguments = {
        "backup_path": data["backup"],
        "candidate_path": data["candidate"],
        "workspace": data["workspace"],
        "trusted_backup_sha256": data["checksum"],
        "trusted_source_schema_sha256": data["fingerprint"],
        "now": NOW,
    }

    arguments.update(overrides)

    return engine.migrate_verified_backup(
        **arguments
    )


def assert_source_preserved(data):

    assert database_state(
        data["connection"]
    ) == data["source_state"]

    for path, content in data["backup_inventory"].items():

        assert path.read_bytes() == content


def assert_no_candidate(data):

    assert list(
        data["workspace"].iterdir()
    ) == []


def test_successful_backup_bound_migration(
    prepared_backup,
):

    data = prepared_backup

    result = migrate(data)

    assert result.backup_path == data["backup"]

    assert result.candidate_path == data["candidate"]

    assert result.backup_sha256 == data["checksum"]

    assert result.candidate_sha256 == hashlib.sha256(
        data["candidate"].read_bytes()
    ).hexdigest()

    assert result.migration.schema_published is False

    assert result.migration.transferred_permissions == (
        0 if data["empty"] else 1
    )

    assert_source_preserved(data)

    with closing(
        sqlite3.connect(str(data["candidate"]))
    ) as c:

        c.execute("PRAGMA foreign_keys=ON")
        c.execute("BEGIN IMMEDIATE")

        assert c.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0] == 4

        verify_transfer_completion(
            c,
            expected_schema_sha256=(
                result.migration.final_schema_sha256
            ),
        )

        verify_legacy_freeze(
            c,
            expected_schema_sha256=(
                result.migration.final_schema_sha256
            ),
        )

        assert authorize_record_v3(
            c, data["admin"], 2, now=NOW
        )

        assert authorize_record_v3(
            c, data["limited"], 2, now=NOW
        ) is (not data["empty"])

        assert not authorize_record_v3(
            c, data["limited"], 1, now=NOW
        )

        c.rollback()


@pytest.mark.parametrize(
    "field,value",
    [
        ("trusted_backup_sha256", None),
        ("trusted_backup_sha256", ""),
        ("trusted_backup_sha256", "A" * 64),
        ("trusted_backup_sha256", "0" * 63),
        ("trusted_backup_sha256", "g" * 64),
        ("trusted_source_schema_sha256", None),
        ("trusted_source_schema_sha256", ""),
        ("trusted_source_schema_sha256", "A" * 64),
    ],
)
def test_invalid_trusted_digest(
    prepared_backup,
    field,
    value,
):

    data = prepared_backup

    with pytest.raises(
        engine.BackupBoundMigrationError,
        match="Trusted SHA256",
    ):

        migrate(data, **{field: value})

    assert_no_candidate(data)
    assert_source_preserved(data)


@pytest.mark.parametrize(
    "field",
    (
        "trusted_backup_sha256",
        "trusted_source_schema_sha256",
    ),
)
def test_wrong_trusted_digest(
    prepared_backup,
    field,
):

    data = prepared_backup

    with pytest.raises(Exception) as error:

        migrate(data, **{field: "0" * 64})

    assert not isinstance(
        error.value,
        (TypeError, AttributeError, NameError),
    )

    assert_no_candidate(data)
    assert_source_preserved(data)


def test_existing_candidate_not_overwritten(
    prepared_backup,
):

    data = prepared_backup

    data["candidate"].write_bytes(
        b"existing candidate"
    )

    with pytest.raises(
        engine.BackupBoundMigrationError,
        match="already exists",
    ):

        migrate(data)

    assert data["candidate"].read_bytes() == (
        b"existing candidate"
    )

    assert_source_preserved(data)


def test_destination_outside_workspace(
    prepared_backup,
):

    data = prepared_backup

    outside = (
        data["workspace"].parent / "outside.db"
    )

    with pytest.raises(
        engine.BackupBoundMigrationError,
        match="inside workspace",
    ):

        migrate(data, candidate_path=outside)

    assert not outside.exists()

    assert_no_candidate(data)
    assert_source_preserved(data)


def test_relative_candidate_rejected(
    prepared_backup,
):

    data = prepared_backup

    with pytest.raises(
        engine.BackupBoundMigrationError,
        match="Absolute file paths",
    ):

        migrate(
            data,
            candidate_path=Path("relative.db"),
        )

    assert_no_candidate(data)
    assert_source_preserved(data)


def test_wrong_candidate_extension(
    prepared_backup,
):

    data = prepared_backup

    with pytest.raises(
        engine.BackupBoundMigrationError,
        match="extension",
    ):

        migrate(
            data,
            candidate_path=(
                data["workspace"] / "candidate.txt"
            ),
        )

    assert_no_candidate(data)
    assert_source_preserved(data)


@pytest.mark.parametrize(
    "suffix",
    ("-wal", "-shm", "-journal"),
)
def test_existing_sidecar_rejected(
    prepared_backup,
    suffix,
):

    data = prepared_backup

    sidecar = Path(
        str(data["candidate"]) + suffix
    )

    sidecar.write_bytes(b"existing sidecar")

    with pytest.raises(
        engine.BackupBoundMigrationError,
        match="sidecar already exists",
    ):

        migrate(data)

    assert sidecar.read_bytes() == (
        b"existing sidecar"
    )

    assert not data["candidate"].exists()

    assert_source_preserved(data)


def test_migration_replay_rejected(
    prepared_backup,
):

    data = prepared_backup

    result = migrate(data)

    previous = data["candidate"].read_bytes()

    with pytest.raises(
        engine.BackupBoundMigrationError,
        match="already exists",
    ):

        migrate(data)

    assert data["candidate"].read_bytes() == previous

    assert_source_preserved(data)


def test_result_is_immutable(
    prepared_backup,
):

    result = migrate(prepared_backup)

    with pytest.raises(
        dataclasses.FrozenInstanceError
    ):

        result.candidate_sha256 = "0" * 64


class InjectedFailure(RuntimeError):
    pass


@pytest.mark.parametrize(
    "checkpoint",
    (
        "prepare_atomic_v5_candidate",
        "verify_transfer_completion",
        "verify_legacy_freeze",
        "verify_permission_references",
        "verify_committed_candidate",
    ),
)
def test_failure_cleanup_and_retry(
    prepared_backup,
    monkeypatch,
    checkpoint,
):

    data = prepared_backup

    original = getattr(engine, checkpoint)

    def fail(*args, **kwargs):

        original(*args, **kwargs)

        raise InjectedFailure(checkpoint)

    with monkeypatch.context() as patch:

        patch.setattr(
            engine,
            checkpoint,
            fail,
        )

        with pytest.raises(
            InjectedFailure,
            match=checkpoint,
        ):

            migrate(data)

    assert_no_candidate(data)
    assert_source_preserved(data)

    result = migrate(data)

    assert result.candidate_path.exists()

    assert_source_preserved(data)


@pytest.mark.parametrize(
    "exception_type",
    (KeyboardInterrupt, SystemExit),
)
def test_interruption_cleanup(
    prepared_backup,
    monkeypatch,
    exception_type,
):

    data = prepared_backup

    original = engine.prepare_atomic_v5_candidate

    def interrupt(*args, **kwargs):

        original(*args, **kwargs)

        raise exception_type(
            "Synthetic interruption"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            engine,
            "prepare_atomic_v5_candidate",
            interrupt,
        )

        with pytest.raises(
            exception_type,
            match="Synthetic interruption",
        ):

            migrate(data)

    assert_no_candidate(data)
    assert_source_preserved(data)


def test_backup_changed_after_verification(
    prepared_backup,
    monkeypatch,
):

    data = prepared_backup

    original = engine.verify_backup

    def mutate_after_verification(*args, **kwargs):

        result = original(*args, **kwargs)

        with data["backup"].open("ab") as handle:

            handle.write(b"synthetic mutation")

        return result

    with monkeypatch.context() as patch:

        patch.setattr(
            engine,
            "verify_backup",
            mutate_after_verification,
        )

        with pytest.raises(
            engine.BackupBoundMigrationError,
            match="Backup changed during candidate copy",
        ):

            migrate(data)

    assert_no_candidate(data)

    data["backup"].write_bytes(
        data["backup_inventory"][data["backup"]]
    )

    assert_source_preserved(data)
