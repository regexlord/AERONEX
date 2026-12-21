from datetime import datetime, timezone

import pytest

from test_migration_v5_schema import v4

from backend.database.migration_v5 import (
    install_v5_candidate_schema,
)

from backend.database import legacy_permission_transfer as transfer

from backend.permissions.database_authorization_v3 import (
    authorize_record_v3,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

pytestmark = pytest.mark.security

NOW = datetime(
    2026, 12, 2, tzinfo=timezone.utc
)

STAMP = "2026-12-01 12:30:45"


def identity(c, name):
    return c.execute(
        "SELECT user_id FROM users WHERE name=?",
        (name,),
    ).fetchone()[0]


def seed(c, scope="record", target="2", stamp=STAMP):
    c.execute("DELETE FROM user_permissions")

    admin = identity(c, "admin")
    limited = identity(c, "limited")

    c.execute(
        "INSERT INTO user_permissions "
        "(id,user_id,scope,target,granted_by,created_at) "
        "VALUES (100,?,?,?,?,?)",
        (limited, scope, target, admin, stamp),
    )

    return admin, limited


def run(c, fingerprint):
    return transfer.transfer_legacy_permissions(
        c,
        expected_schema_sha256=fingerprint,
        now=NOW,
    )


def count(c):
    return c.execute(
        "SELECT COUNT(*) FROM individual_permissions_v2"
    ).fetchone()[0]


@pytest.mark.parametrize(
    "value",
    [
        "2026-12-01 12:30:45",
        "2024-02-29 00:00:00",
        "2000-02-29 23:59:59",
        "2026-01-01 00:00:00",
        "0001-01-01 00:00:00",
    ],
)
def test_valid_timestamp(value):
    parsed = transfer.convert_legacy_timestamp(value)
    assert parsed.tzinfo == timezone.utc
    assert parsed.isoformat(
        sep=" ", timespec="seconds"
    )[:19] == value


@pytest.mark.parametrize(
    "value",
    [
        None, 123, "", "2026-02-29 12:00:00",
        "2026-13-01 12:00:00",
        "2026-12-01 25:00:00",
        "2026-12-01",
        "2026-12-01T12:00:00+03:00",
        "2026-1-1 00:00:00",
        " 2026-12-01 12:00:00",
        "1900-02-29 00:00:00",
        "2026-12-01 12:00:60",
    ],
)
def test_invalid_timestamp(value):
    with pytest.raises(transfer.LegacyTransferError):
        transfer.convert_legacy_timestamp(value)


@pytest.mark.parametrize(
    "grantor_role,disabled",
    [
        ("01", False),
        ("01", True),
        ("02", False),
        ("02", True),
        ("03", False),
        ("03", True),
    ],
)
def test_historical_grantor(v4, grantor_role, disabled):
    c = v4
    admin, limited = seed(c)

    c.execute(
        "UPDATE users SET role=? WHERE user_id=?",
        (grantor_role, admin),
    )

    if disabled:
        c.execute(
            "UPDATE users SET digest='!disabled' "
            "WHERE user_id=?",
            (admin,),
        )

    fingerprint = install_v5_candidate_schema(c)

    assert run(c, fingerprint) == 1

    row = c.execute(
        "SELECT id,user_id,granted_by,effect,created_at,"
        "expires_at,reason FROM individual_permissions_v2"
    ).fetchone()

    assert tuple(row) == (
        100, limited, admin, "ALLOW",
        "2026-12-01T12:30:45.000000+00:00",
        None, transfer.LEGACY_REASON,
    )

    assert authorize_record_v3(
        c, limited, 2, now=NOW
    ) is True


@pytest.mark.parametrize("role", ["01", "02", "03"])
@pytest.mark.parametrize("disabled", [False, True])
def test_historical_subject(v4, role, disabled):
    c = v4
    admin, limited = seed(c)

    c.execute(
        "UPDATE users SET role=? WHERE user_id=?",
        (role, limited),
    )

    if disabled:
        c.execute(
            "UPDATE users SET digest='!disabled' "
            "WHERE user_id=?",
            (limited,),
        )

    fingerprint = install_v5_candidate_schema(c)

    assert run(c, fingerprint) == 1
    assert count(c) == 1

    assert authorize_record_v3(
        c, limited, 2, now=NOW
    ) is (not disabled)


@pytest.mark.parametrize(
    "scope,target",
    [
        ("record", "2"),
        ("branch", "ROOT"),
        ("category", "document"),
    ],
)
def test_supported_scopes(v4, scope, target):
    c = v4
    admin, limited = seed(c, scope, target)

    fingerprint = install_v5_candidate_schema(c)

    old = transfer.read_legacy_permissions(c)

    assert run(c, fingerprint) == 1
    assert transfer.read_legacy_permissions(c) == old
    assert schema_fingerprint(c) == fingerprint

    assert authorize_record_v3(
        c, limited, 2, now=NOW
    ) is True

    bindings = c.execute(
        "SELECT COUNT(*) "
        "FROM individual_permissions_v2_branch_bindings"
    ).fetchone()[0]

    assert bindings == int(scope == "branch")

    assert c.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] == 4

    assert c.in_transaction


@pytest.mark.parametrize(
    "scope,target",
    [
        ("record", "999999"),
        ("record", "02"),
        ("record", "0"),
        ("record", "-2"),
        ("record", "2 "),
        ("branch", "MISSING"),
        ("branch", "root"),
        ("branch", "ROOT--01"),
        ("category", "invalid"),
        ("category", "DOCUMENT"),
    ],
)
def test_invalid_targets(v4, scope, target):
    c = v4
    seed(c, scope, target)

    fingerprint = install_v5_candidate_schema(c)

    old = transfer.read_legacy_permissions(c)

    with pytest.raises(Exception):
        run(c, fingerprint)

    assert count(c) == 0
    assert transfer.read_legacy_permissions(c) == old
    assert schema_fingerprint(c) == fingerprint


@pytest.mark.parametrize(
    "stamp",
    [
        "invalid",
        "2026-02-29 00:00:00",
        "2026-12-03 00:00:00",
    ],
)
def test_invalid_stored_timestamp(v4, stamp):
    c = v4
    seed(c, stamp=stamp)

    fingerprint = install_v5_candidate_schema(c)

    with pytest.raises(transfer.LegacyTransferError):
        run(c, fingerprint)

    assert count(c) == 0


def test_empty_transfer(v4):
    c = v4
    c.execute("DELETE FROM user_permissions")

    fingerprint = install_v5_candidate_schema(c)

    assert run(c, fingerprint) == 0
    assert count(c) == 0


def test_duplicate_transfer_rejected(v4):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)

    assert run(c, fingerprint) == 1

    with pytest.raises(transfer.LegacyTransferError):
        run(c, fingerprint)

    assert count(c) == 1


def test_wrong_fingerprint(v4):
    c = v4
    seed(c)
    install_v5_candidate_schema(c)

    with pytest.raises(Exception):
        run(c, "0" * 64)

    assert count(c) == 0


def test_wrong_schema_version(v4):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)
    c.execute("PRAGMA main.user_version=5")

    with pytest.raises(transfer.LegacyTransferError):
        run(c, fingerprint)

    assert count(c) == 0


def test_temp_shadow_rejected(v4):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)

    c.execute(
        "CREATE TEMP TABLE user_permissions(id INTEGER)"
    )

    with pytest.raises(transfer.LegacyTransferError):
        run(c, fingerprint)

    assert count(c) == 0


def test_attached_database_rejected(v4):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)

    c.execute("ATTACH DATABASE ':memory:' AS extra")

    with pytest.raises(transfer.LegacyTransferError):
        run(c, fingerprint)

    assert count(c) == 0


def test_caller_rollback(v4):
    c = v4
    seed(c)

    fingerprint = install_v5_candidate_schema(c)

    c.execute("SAVEPOINT caller_probe")

    assert run(c, fingerprint) == 1

    c.execute("ROLLBACK TO SAVEPOINT caller_probe")
    c.execute("RELEASE SAVEPOINT caller_probe")

    assert count(c) == 0
    assert len(transfer.read_legacy_permissions(c)) == 1


def test_final_verification_rollback(v4, monkeypatch):
    c = v4
    seed(c, "branch", "ROOT")

    fingerprint = install_v5_candidate_schema(c)

    def fail(connection):
        raise RuntimeError("Injected verification failure")

    monkeypatch.setattr(
        transfer, "verify_permission_references", fail
    )

    with pytest.raises(
        RuntimeError, match="Injected verification failure"
    ):
        run(c, fingerprint)

    assert count(c) == 0

    assert c.execute(
        "SELECT COUNT(*) "
        "FROM individual_permissions_v2_branch_bindings"
    ).fetchone()[0] == 0

    assert len(transfer.read_legacy_permissions(c)) == 1
    assert schema_fingerprint(c) == fingerprint


def test_multiple_rows_atomicity(v4):
    c = v4
    admin, limited = seed(c)

    c.execute(
        "INSERT INTO user_permissions "
        "(id,user_id,scope,target,granted_by,created_at) "
        "VALUES (101,?,?,?,?,?)",
        (limited, "record", "999999", admin, STAMP),
    )

    fingerprint = install_v5_candidate_schema(c)

    with pytest.raises(Exception):
        run(c, fingerprint)

    assert count(c) == 0
    assert len(transfer.read_legacy_permissions(c)) == 2
