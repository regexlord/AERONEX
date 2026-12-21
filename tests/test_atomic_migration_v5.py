import dataclasses
import hashlib

from datetime import datetime, timezone

import pytest

from backend.database.provider import sqlite3

from backend.database import atomic_migration_v5 as migration

from backend.database.legacy_write_freeze import (
    verify_legacy_freeze,
)

from backend.database.transfer_completion import (
    verify_transfer_completion,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

from backend.permissions.database_authorization_v3 import (
    authorize_record_v3,
)

from test_migration_v5_schema import v4


NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


@pytest.fixture(params=[True, False])
def source(v4, request):

    c = v4

    c.execute("DELETE FROM user_permissions")

    admin = c.execute(
        "SELECT user_id FROM users WHERE role='01'"
    ).fetchone()[0]

    limited = c.execute(
        "SELECT user_id FROM users WHERE role='03'"
    ).fetchone()[0]

    empty = request.param

    if not empty:

        c.execute(
            "INSERT INTO user_permissions("
            "id,user_id,scope,target,granted_by,created_at)"
            " VALUES(?,?,?,?,?,?)",
            (
                100,
                limited,
                "record",
                "2",
                admin,
                "2026-12-01 12:30:45",
            ),
        )

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    return c, admin, limited, empty


def database_state(c):

    schema = tuple(
        tuple(row)
        for row in c.execute(
            "SELECT type,name,tbl_name,sql "
            "FROM main.sqlite_master "
            "ORDER BY type,name"
        )
    )

    tables = c.execute(
        "SELECT name FROM main.sqlite_master "
        "WHERE type='table' ORDER BY name"
    ).fetchall()

    contents = []

    for row in tables:

        name = row[0]
        quoted = '"' + name.replace('"', '""') + '"'

        values = tuple(
            tuple(value)
            for value in c.execute(
                "SELECT * FROM main." + quoted
            )
        )

        contents.append(
            (name, tuple(sorted(values, key=repr)))
        )

    version = c.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0]

    return schema, tuple(contents), version


def prepare(c):

    return migration.prepare_atomic_v5_candidate(
        c,
        expected_source_schema_sha256=schema_fingerprint(c),
        now=NOW,
    )


def test_successful_atomic_candidate(source):

    c, admin, limited, empty = source

    previous = schema_fingerprint(c)

    result = prepare(c)

    assert result.source_version == 4
    assert result.candidate_version == 5
    assert result.schema_published is False

    assert result.source_schema_sha256 == previous

    assert result.transferred_permissions == (
        0 if empty else 1
    )

    assert result.final_schema_sha256 == schema_fingerprint(c)

    fingerprints = {
        result.source_schema_sha256,
        result.installed_schema_sha256,
        result.transferred_schema_sha256,
        result.final_schema_sha256,
    }

    assert len(fingerprints) == 4
    assert all(len(value) == 64 for value in fingerprints)

    assert c.in_transaction

    assert c.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] == 4

    verify_transfer_completion(
        c,
        expected_schema_sha256=result.final_schema_sha256,
    )

    verify_legacy_freeze(
        c,
        expected_schema_sha256=result.final_schema_sha256,
    )


def test_authorization_parity(source):

    c, admin, limited, empty = source

    prepare(c)

    assert authorize_record_v3(
        c, admin, 1, now=NOW
    )

    assert authorize_record_v3(
        c, admin, 2, now=NOW
    )

    assert not authorize_record_v3(
        c, limited, 1, now=NOW
    )

    assert authorize_record_v3(
        c, limited, 2, now=NOW
    ) is (not empty)

    assert not authorize_record_v3(
        c, limited, 999999, now=NOW
    )


def test_caller_rollback_restores_v4(source):

    c, admin, limited, empty = source

    previous = database_state(c)

    prepare(c)

    assert database_state(c) != previous

    c.rollback()

    assert not c.in_transaction

    assert database_state(c) == previous


def test_wrong_fingerprint_rejected(source):

    c, admin, limited, empty = source

    previous = database_state(c)

    with pytest.raises(Exception) as error:

        migration.prepare_atomic_v5_candidate(
            c,
            expected_source_schema_sha256="0" * 64,
            now=NOW,
        )

    assert not isinstance(
        error.value,
        (TypeError, AttributeError, NameError),
    )

    assert database_state(c) == previous
    assert c.in_transaction


def test_replay_rejected(source):

    c, admin, limited, empty = source

    original_fingerprint = schema_fingerprint(c)

    prepare(c)

    previous = database_state(c)

    with pytest.raises(Exception) as error:

        migration.prepare_atomic_v5_candidate(
            c,
            expected_source_schema_sha256=original_fingerprint,
            now=NOW,
        )

    assert not isinstance(
        error.value,
        (TypeError, AttributeError, NameError),
    )

    assert database_state(c) == previous
    assert c.in_transaction


def test_idle_connection_rejected(source):

    c, admin, limited, empty = source

    c.commit()

    previous = database_state(c)

    with pytest.raises(Exception) as error:

        migration.prepare_atomic_v5_candidate(
            c,
            expected_source_schema_sha256=schema_fingerprint(c),
            now=NOW,
        )

    assert not isinstance(
        error.value,
        (TypeError, AttributeError, NameError),
    )

    assert database_state(c) == previous
    assert not c.in_transaction


def test_result_is_immutable(source):

    c, admin, limited, empty = source

    result = prepare(c)

    with pytest.raises(dataclasses.FrozenInstanceError):

        result.schema_published = True


@pytest.mark.parametrize(
    "stage",
    [
        "install_v5_candidate_schema",
        "complete_legacy_transfer",
        "install_legacy_write_freeze",
        "verify_permission_references",
        "verify_database_integrity",
    ],
)
def test_failure_after_stage_rolls_back(
    source,
    monkeypatch,
    stage,
):

    c, admin, limited, empty = source

    previous = database_state(c)

    original = getattr(migration, stage)

    class InjectedMigrationFailure(RuntimeError):
        pass

    def fail_after_stage(*args, **kwargs):

        original(*args, **kwargs)

        raise InjectedMigrationFailure(stage)

    monkeypatch.setattr(
        migration,
        stage,
        fail_after_stage,
    )

    with pytest.raises(
        InjectedMigrationFailure,
        match=stage,
    ):

        prepare(c)

    assert c.in_transaction
    assert database_state(c) == previous

    monkeypatch.setattr(
        migration,
        stage,
        original,
    )

    result = prepare(c)

    assert result.transferred_permissions == (
        0 if empty else 1
    )

    assert result.schema_published is False


def test_archive_is_frozen(source):

    c, admin, limited, empty = source

    prepare(c)

    previous = database_state(c)

    with pytest.raises(sqlite3.IntegrityError):

        c.execute(
            "INSERT INTO user_permissions("
            "id,user_id,scope,target,granted_by,created_at)"
            " VALUES(?,?,?,?,?,?)",
            (
                999,
                limited,
                "record",
                "1",
                admin,
                "2026-12-01 12:30:45",
            ),
        )

    assert database_state(c) == previous


def test_outer_transaction_changes_preserved(source):

    c, admin, limited, empty = source

    c.execute(
        "UPDATE records SET title=? WHERE id=2",
        ("Caller-owned change",),
    )

    previous = database_state(c)

    with pytest.raises(Exception) as error:

        migration.prepare_atomic_v5_candidate(
            c,
            expected_source_schema_sha256="0" * 64,
            now=NOW,
        )

    assert not isinstance(
        error.value,
        (TypeError, AttributeError, NameError),
    )

    assert c.in_transaction
    assert database_state(c) == previous

    result = prepare(c)

    assert c.execute(
        "SELECT title FROM records WHERE id=2"
    ).fetchone()[0] == "Caller-owned change"

    assert result.schema_published is False
