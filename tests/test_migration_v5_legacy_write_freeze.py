from datetime import datetime, timezone

import pytest

from backend.database.provider import sqlite3

from backend.database.migration_v5 import (
    install_v5_candidate_schema,
)

from backend.database.transfer_completion import (
    complete_legacy_transfer,
    verify_transfer_completion,
    read_target_permissions,
)

from backend.database.legacy_permission_transfer import (
    read_legacy_permissions,
)

from backend.database.legacy_write_freeze import (
    LegacyFreezeError,
    install_legacy_write_freeze,
    verify_legacy_freeze,
    verify_freeze_structure,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

from backend.permissions.database_authorization_v3 import (
    authorize_record_v3,
)

from test_migration_v5_schema import v4


pytestmark = pytest.mark.security

NOW = datetime(
    2026, 12, 2,
    tzinfo=timezone.utc,
)

STAMP = "2026-12-01 12:30:45"


@pytest.fixture
def transferred(v4):

    c = v4

    admin = c.execute(
        "SELECT user_id FROM users WHERE name='admin'"
    ).fetchone()[0]

    limited = c.execute(
        "SELECT user_id FROM users WHERE name='limited'"
    ).fetchone()[0]

    c.execute("DELETE FROM user_permissions")

    c.executemany(
        "INSERT INTO user_permissions("
        "id,user_id,scope,target,granted_by,created_at"
        ") VALUES(?,?,?,?,?,?)",
        (
            (100, limited, "record", "2", admin, STAMP),
            (101, limited, "branch", "ROOT", admin, STAMP),
        ),
    )

    candidate = install_v5_candidate_schema(c)

    count, final = complete_legacy_transfer(
        c,
        expected_schema_sha256=candidate,
        now=NOW,
    )

    assert count == 2

    return c, admin, limited, final


@pytest.fixture
def frozen(transferred):

    c, admin, limited, previous = transferred

    final = install_legacy_write_freeze(
        c,
        expected_schema_sha256=previous,
    )

    assert final != previous

    return c, admin, limited, final


def test_freeze_installation(frozen):

    c, _, _, final = frozen

    assert verify_legacy_freeze(
        c,
        expected_schema_sha256=final,
    )

    assert verify_transfer_completion(
        c,
        expected_schema_sha256=final,
    )

    assert len(read_legacy_permissions(c)) == 2

    assert c.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] == 4


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE user_permissions SET target='1' WHERE id=100",

        "UPDATE user_permissions SET target=target",

        "UPDATE OR REPLACE user_permissions "
        "SET scope='branch',target='ROOT' WHERE id=100",

        "UPDATE OR IGNORE user_permissions "
        "SET target='1' WHERE id=100",

        "DELETE FROM user_permissions WHERE id=100",

        "DELETE FROM user_permissions",

        "DELETE FROM main.user_permissions WHERE id=101",
    ],
)
def test_existing_row_mutations(frozen, sql):

    c, _, _, final = frozen

    before = read_legacy_permissions(c)

    with pytest.raises(
        sqlite3.DatabaseError,
        match="Legacy permission archive is read-only",
    ):

        c.execute(sql)

    assert read_legacy_permissions(c) == before

    assert verify_legacy_freeze(
        c,
        expected_schema_sha256=final,
    )


@pytest.mark.parametrize(
    "mode",
    [
        "",
        "OR REPLACE",
        "OR IGNORE",
        "OR ABORT",
        "OR FAIL",
        "OR ROLLBACK",
    ],
)
@pytest.mark.parametrize(
    "existing",
    [True, False],
)
def test_insert_modes(frozen, mode, existing):

    c, admin, limited, final = frozen

    before = read_legacy_permissions(c)

    permission_id = 100 if existing else 200

    with pytest.raises(
        sqlite3.DatabaseError,
        match="Legacy permission archive is read-only",
    ):

        c.execute(
            "INSERT " + mode + " INTO user_permissions("
            "id,user_id,scope,target,granted_by,created_at"
            ") VALUES(?,?,?,?,?,?)",
            (
                permission_id,
                limited,
                "category",
                "image",
                admin,
                STAMP,
            ),
        )

    assert c.in_transaction
    assert read_legacy_permissions(c) == before

    assert verify_legacy_freeze(
        c,
        expected_schema_sha256=final,
    )


@pytest.mark.parametrize(
    "action",
    [
        "DO NOTHING",
        "DO UPDATE SET target=excluded.target",
    ],
)
def test_upsert(frozen, action):

    c, admin, limited, final = frozen

    before = read_legacy_permissions(c)

    with pytest.raises(
        sqlite3.DatabaseError,
        match="Legacy permission archive is read-only",
    ):

        c.execute(
            "INSERT INTO user_permissions("
            "id,user_id,scope,target,granted_by,created_at"
            ") VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(id) " + action,
            (
                100,
                limited,
                "record",
                "1",
                admin,
                STAMP,
            ),
        )

    assert read_legacy_permissions(c) == before

    assert verify_legacy_freeze(
        c,
        expected_schema_sha256=final,
    )


def test_repeat_installation(frozen):

    c, _, _, final = frozen

    with pytest.raises(LegacyFreezeError):

        install_legacy_write_freeze(
            c,
            expected_schema_sha256=final,
        )

    assert schema_fingerprint(c) == final


def test_wrong_reference(transferred):

    c, _, _, final = transferred

    with pytest.raises(Exception):

        install_legacy_write_freeze(
            c,
            expected_schema_sha256="0" * 64,
        )

    assert schema_fingerprint(c) == final


def test_uncompleted_transfer(v4):

    candidate = install_v5_candidate_schema(v4)

    with pytest.raises(Exception):

        install_legacy_write_freeze(
            v4,
            expected_schema_sha256=candidate,
        )

    assert schema_fingerprint(v4) == candidate


def test_drift_rejected_before_freeze(transferred):

    c, _, _, final = transferred

    c.execute(
        "UPDATE user_permissions "
        "SET target='1' WHERE id=100"
    )

    with pytest.raises(Exception):

        install_legacy_write_freeze(
            c,
            expected_schema_sha256=final,
        )

    assert schema_fingerprint(c) == final


def test_installation_rollback(
    transferred,
    monkeypatch,
):

    import backend.database.legacy_write_freeze as module

    c, _, _, final = transferred

    before = read_legacy_permissions(c)

    def injected_failure(*args, **kwargs):
        raise RuntimeError("Injected verification failure")

    monkeypatch.setattr(
        module,
        "verify_legacy_freeze",
        injected_failure,
    )

    with pytest.raises(
        RuntimeError,
        match="Injected verification failure",
    ):

        install_legacy_write_freeze(
            c,
            expected_schema_sha256=final,
        )

    assert schema_fingerprint(c) == final
    assert read_legacy_permissions(c) == before

    assert c.execute(
        "SELECT 1 FROM main.sqlite_master "
        "WHERE name='permissions_cleanup_record'"
    ).fetchone()


def test_caller_rollback(transferred):

    c, _, _, final = transferred

    c.execute("SAVEPOINT caller_freeze")

    install_legacy_write_freeze(
        c,
        expected_schema_sha256=final,
    )

    c.execute("ROLLBACK TO caller_freeze")
    c.execute("RELEASE caller_freeze")

    assert schema_fingerprint(c) == final

    assert verify_transfer_completion(
        c,
        expected_schema_sha256=final,
    )


def test_record_deletion_preserves_history(frozen):

    c, _, limited, final = frozen

    legacy = read_legacy_permissions(c)
    target = read_target_permissions(c)

    assert authorize_record_v3(
        c, limited, 2, now=NOW
    )

    cursor = c.execute(
        "DELETE FROM records WHERE id=2"
    )

    assert cursor.rowcount == 1

    assert read_legacy_permissions(c) == legacy
    assert read_target_permissions(c) == target

    assert not authorize_record_v3(
        c, limited, 2, now=NOW
    )

    assert verify_legacy_freeze(
        c,
        expected_schema_sha256=final,
    )


def test_user_deactivation(frozen):

    c, _, limited, final = frozen

    before = read_legacy_permissions(c)

    c.execute(
        "UPDATE users SET digest='!disabled' "
        "WHERE user_id=?",
        (limited,),
    )

    assert not authorize_record_v3(
        c, limited, 2, now=NOW
    )

    assert read_legacy_permissions(c) == before

    assert verify_legacy_freeze(
        c,
        expected_schema_sha256=final,
    )


def test_record_title_update(frozen):

    c, _, _, final = frozen

    cursor = c.execute(
        "UPDATE records SET title='Updated title' "
        "WHERE id=2"
    )

    assert cursor.rowcount == 1

    assert verify_legacy_freeze(
        c,
        expected_schema_sha256=final,
    )


@pytest.mark.parametrize(
    "operation",
    ["insert", "update", "delete"],
)
def test_missing_trigger_detection(
    frozen,
    operation,
):

    c, _, _, final = frozen

    c.execute(
        "DROP TRIGGER legacy_permissions_no_"
        + operation
    )

    with pytest.raises(LegacyFreezeError):

        verify_freeze_structure(c)

    with pytest.raises(Exception):

        verify_legacy_freeze(
            c,
            expected_schema_sha256=final,
        )


def test_empty_archive(v4):

    c = v4

    admin = c.execute(
        "SELECT user_id FROM users WHERE name='admin'"
    ).fetchone()[0]

    limited = c.execute(
        "SELECT user_id FROM users WHERE name='limited'"
    ).fetchone()[0]

    c.execute("DELETE FROM user_permissions")

    candidate = install_v5_candidate_schema(c)

    count, final = complete_legacy_transfer(
        c,
        expected_schema_sha256=candidate,
        now=NOW,
    )

    assert count == 0

    final = install_legacy_write_freeze(
        c,
        expected_schema_sha256=final,
    )

    with pytest.raises(
        sqlite3.DatabaseError,
        match="Legacy permission archive is read-only",
    ):

        c.execute(
            "INSERT INTO user_permissions("
            "user_id,scope,target,granted_by,created_at"
            ") VALUES(?,?,?,?,?)",
            (
                limited,
                "record",
                "2",
                admin,
                STAMP,
            ),
        )

    # Row-level triggers do not fire when no rows match.
    # These statements must remain harmless.

    assert c.execute(
        "DELETE FROM user_permissions"
    ).rowcount == 0

    assert c.execute(
        "UPDATE user_permissions SET target='1'"
    ).rowcount == 0

    assert read_legacy_permissions(c) == ()

    assert verify_legacy_freeze(
        c,
        expected_schema_sha256=final,
    )
