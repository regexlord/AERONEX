import pytest

from test_migration_v5_schema import v4

from test_migration_v5_legacy_transfer import (
    seed,
    count,
    NOW,
    STAMP,
)

from backend.database.migration_v5 import (
    install_v5_candidate_schema,
)

from backend.database import transfer_completion as protection

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

from backend.permissions.database_authorization_v3 import (
    authorize_record_v3,
)

pytestmark = pytest.mark.security


def complete(c, fingerprint):
    return protection.complete_legacy_transfer(
        c,
        expected_schema_sha256=fingerprint,
        now=NOW,
    )


def verify(c, fingerprint):
    return protection.verify_transfer_completion(
        c,
        expected_schema_sha256=fingerprint,
    )


@pytest.mark.parametrize("empty", [True, False])
def test_completion_marker(v4, empty):
    c = v4

    if empty:
        c.execute("DELETE FROM user_permissions")
    else:
        seed(c)

    fingerprint = install_v5_candidate_schema(c)

    transferred, final = complete(c, fingerprint)

    assert transferred == (0 if empty else 1)
    assert final != fingerprint
    assert final == schema_fingerprint(c)
    assert protection.marker_exists(c)
    assert verify(c, final) is True
    assert c.in_transaction

    assert c.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] == 4

    marker = c.execute(
        "SELECT permission_count,source_version,target_version "
        "FROM legacy_permission_transfer_completion"
    ).fetchone()

    assert tuple(marker) == (
        transferred, 4, 5
    )


@pytest.mark.parametrize("empty", [True, False])
def test_replay_rejected(v4, empty):
    c = v4

    if empty:
        c.execute("DELETE FROM user_permissions")
    else:
        seed(c)

    fingerprint = install_v5_candidate_schema(c)
    transferred, final = complete(c, fingerprint)

    for reference in (fingerprint, final):
        with pytest.raises(
            protection.TransferProtectionError,
            match="already completed",
        ):
            complete(c, reference)

    assert count(c) == transferred
    assert verify(c, final) is True


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM legacy_permission_transfer_completion",
        "UPDATE legacy_permission_transfer_completion "
        "SET permission_count=999",
        "UPDATE OR REPLACE legacy_permission_transfer_completion "
        "SET permission_count=999",
        "INSERT OR REPLACE INTO "
        "legacy_permission_transfer_completion "
        "SELECT * FROM legacy_permission_transfer_completion",
        "REPLACE INTO legacy_permission_transfer_completion "
        "SELECT * FROM legacy_permission_transfer_completion",
    ],
)
def test_marker_immutability(v4, statement):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)
    transferred, final = complete(c, fingerprint)

    original = tuple(c.execute(
        "SELECT * FROM legacy_permission_transfer_completion"
    ).fetchone())

    with pytest.raises(Exception):
        c.execute(statement)

    actual = tuple(c.execute(
        "SELECT * FROM legacy_permission_transfer_completion"
    ).fetchone())

    assert actual == original
    assert verify(c, final) is True


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM user_permissions",
        "UPDATE user_permissions SET target='1'",
        "UPDATE user_permissions "
        "SET created_at='2026-11-01 00:00:00'",
    ],
)
def test_legacy_drift_detected(v4, statement):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)
    transferred, final = complete(c, fingerprint)

    c.execute("SAVEPOINT drift_probe")
    c.execute(statement)

    with pytest.raises(
        protection.TransferProtectionError
    ):
        verify(c, final)

    c.execute("ROLLBACK TO SAVEPOINT drift_probe")
    c.execute("RELEASE SAVEPOINT drift_probe")

    assert verify(c, final) is True


def test_legacy_insert_drift(v4):
    c = v4
    admin, limited = seed(c)

    fingerprint = install_v5_candidate_schema(c)
    transferred, final = complete(c, fingerprint)

    c.execute(
        "INSERT INTO user_permissions "
        "(user_id,scope,target,granted_by,created_at) "
        "VALUES (?,?,?,?,?)",
        (limited, "record", "1", admin, STAMP),
    )

    with pytest.raises(
        protection.TransferProtectionError
    ):
        verify(c, final)


def test_candidate_insert_drift(v4):
    c = v4
    admin, limited = seed(c)

    fingerprint = install_v5_candidate_schema(c)
    transferred, final = complete(c, fingerprint)

    c.execute(
        "INSERT INTO individual_permissions_v2 "
        "(user_id,scope,target,effect,description,"
        "reason,granted_by,created_at,expires_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (
            limited, "record", "1", "ALLOW", "",
            "Synthetic drift probe", admin,
            "2026-12-01T12:30:45.000000+00:00",
            None,
        ),
    )

    with pytest.raises(
        protection.TransferProtectionError
    ):
        verify(c, final)


def test_completion_rollback(v4):
    c = v4
    seed(c, "branch", "ROOT")

    fingerprint = install_v5_candidate_schema(c)

    c.execute("SAVEPOINT caller_completion")

    transferred, final = complete(c, fingerprint)

    assert protection.marker_exists(c)

    c.execute("ROLLBACK TO SAVEPOINT caller_completion")
    c.execute("RELEASE SAVEPOINT caller_completion")

    assert not protection.marker_exists(c)
    assert count(c) == 0
    assert schema_fingerprint(c) == fingerprint

    assert c.execute(
        "SELECT COUNT(*) "
        "FROM individual_permissions_v2_branch_bindings"
    ).fetchone()[0] == 0

    assert complete(c, fingerprint)[0] == 1


def test_verification_failure_rollback(v4, monkeypatch):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)

    def fail(*args, **kwargs):
        raise RuntimeError("Injected completion failure")

    monkeypatch.setattr(
        protection,
        "verify_transfer_completion",
        fail,
    )

    with pytest.raises(
        RuntimeError,
        match="Injected completion failure",
    ):
        complete(c, fingerprint)

    assert not protection.marker_exists(c)
    assert count(c) == 0
    assert schema_fingerprint(c) == fingerprint


def test_invalid_transfer_no_marker(v4):
    c = v4
    seed(c, "record", "999999")

    fingerprint = install_v5_candidate_schema(c)

    with pytest.raises(Exception):
        complete(c, fingerprint)

    assert not protection.marker_exists(c)
    assert count(c) == 0
    assert schema_fingerprint(c) == fingerprint


def test_authorization_preserved(v4):
    c = v4
    admin, limited = seed(c)

    fingerprint = install_v5_candidate_schema(c)
    transferred, final = complete(c, fingerprint)

    assert authorize_record_v3(
        c, limited, 2, now=NOW
    ) is True

    assert authorize_record_v3(
        c, limited, 1, now=NOW
    ) is False

    assert verify(c, final) is True


def test_marker_schema_tampering(v4):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)
    transferred, final = complete(c, fingerprint)

    c.execute(
        "DROP TRIGGER legacy_transfer_completion_no_delete"
    )

    with pytest.raises(Exception):
        verify(c, final)


def test_wrong_reference(v4):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)
    transferred, final = complete(c, fingerprint)

    with pytest.raises(Exception):
        verify(c, "0" * 64)


def test_missing_marker(v4):
    c = v4

    fingerprint = install_v5_candidate_schema(c)

    with pytest.raises(
        protection.TransferProtectionError,
        match="marker missing",
    ):
        verify(c, fingerprint)


def test_temp_shadow_rejected(v4):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)
    transferred, final = complete(c, fingerprint)

    c.execute(
        "CREATE TEMP TABLE user_permissions(id INTEGER)"
    )

    with pytest.raises(
        protection.TransferProtectionError
    ):
        verify(c, final)


def test_attached_database_rejected(v4):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)
    transferred, final = complete(c, fingerprint)

    c.execute("ATTACH DATABASE ':memory:' AS extra")

    with pytest.raises(
        protection.TransferProtectionError
    ):
        verify(c, final)


def test_wrong_schema_version(v4):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)
    transferred, final = complete(c, fingerprint)

    c.execute("PRAGMA main.user_version=5")

    with pytest.raises(
        protection.TransferProtectionError
    ):
        verify(c, final)


def test_digest_determinism():
    rows = ((1, "ROOT"), (2, "document"))

    assert protection.rows_digest(rows) == (
        protection.rows_digest(rows)
    )

    assert protection.rows_digest(rows) != (
        protection.rows_digest(tuple(reversed(rows)))
    )

    assert len(protection.rows_digest(rows)) == 64


def test_empty_digest():
    assert len(protection.rows_digest(())) == 64

    assert protection.rows_digest(()) != (
        protection.rows_digest(((1,),))
    )
