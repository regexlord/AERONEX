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

from backend.database.legacy_permission_transfer import (
    LegacyTransferError,
    transfer_legacy_permissions,
    require_transfer_context,
    read_legacy_permissions,
)

from backend.database.transfer_completion import (
    complete_legacy_transfer,
    verify_transfer_completion,
    marker_exists,
    read_target_permissions,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

pytestmark = pytest.mark.security


def raw(c, fingerprint):
    return transfer_legacy_permissions(
        c,
        expected_schema_sha256=fingerprint,
        now=NOW,
    )


def complete(c, fingerprint):
    return complete_legacy_transfer(
        c,
        expected_schema_sha256=fingerprint,
        now=NOW,
    )


def verify(c, fingerprint):
    return verify_transfer_completion(
        c,
        expected_schema_sha256=fingerprint,
    )


def prepare(c, empty):
    if empty:
        c.execute("DELETE FROM user_permissions")
    else:
        seed(c)

    return install_v5_candidate_schema(c)


@pytest.mark.parametrize("empty", [True, False])
@pytest.mark.parametrize("reference", ["old", "final"])
def test_raw_replay_rejected(v4, empty, reference):
    c = v4

    candidate = prepare(c, empty)
    transferred, final = complete(c, candidate)

    selected = (
        candidate if reference == "old" else final
    )

    old_source = read_legacy_permissions(c)
    old_target = read_target_permissions(c)

    with pytest.raises(
        LegacyTransferError,
        match="already completed",
    ):
        raw(c, selected)

    assert read_legacy_permissions(c) == old_source
    assert read_target_permissions(c) == old_target
    assert count(c) == transferred
    assert verify(c, final) is True
    assert schema_fingerprint(c) == final
    assert c.in_transaction


@pytest.mark.parametrize("empty", [True, False])
def test_direct_context_rejected(v4, empty):
    c = v4

    candidate = prepare(c, empty)
    transferred, final = complete(c, candidate)

    with pytest.raises(
        LegacyTransferError,
        match="already completed",
    ):
        require_transfer_context(c, final)

    assert verify(c, final) is True


@pytest.mark.parametrize("empty", [True, False])
def test_first_raw_transfer_unchanged(v4, empty):
    c = v4

    candidate = prepare(c, empty)

    assert not marker_exists(c)
    assert raw(c, candidate) == (0 if empty else 1)
    assert count(c) == (0 if empty else 1)
    assert schema_fingerprint(c) == candidate
    assert c.in_transaction


@pytest.mark.parametrize("empty", [True, False])
def test_first_protected_transfer_unchanged(v4, empty):
    c = v4

    candidate = prepare(c, empty)

    transferred, final = complete(c, candidate)

    assert transferred == (0 if empty else 1)
    assert marker_exists(c)
    assert verify(c, final) is True


def test_empty_completion_then_legacy_insert(v4):
    c = v4

    admin, limited = seed(c)
    c.execute("DELETE FROM user_permissions")

    candidate = install_v5_candidate_schema(c)

    transferred, final = complete(c, candidate)
    assert transferred == 0

    c.execute(
        "SAVEPOINT legacy_insert_probe"
    )

    try:
        c.execute(
            "INSERT INTO user_permissions "
            "(user_id,scope,target,granted_by,created_at) "
            "VALUES (?,?,?,?,?)",
            (limited, "record", "2", admin, STAMP),
        )

        with pytest.raises(
            LegacyTransferError,
            match="already completed",
        ):
            raw(c, final)

        assert count(c) == 0

    finally:
        c.execute(
            "ROLLBACK TO SAVEPOINT legacy_insert_probe"
        )
        c.execute(
            "RELEASE SAVEPOINT legacy_insert_probe"
        )

    assert verify(c, final) is True


@pytest.mark.parametrize("empty", [True, False])
def test_completion_rollback_restores_entrypoint(v4, empty):
    c = v4

    candidate = prepare(c, empty)

    c.execute("SAVEPOINT completion_probe")

    transferred, final = complete(c, candidate)

    with pytest.raises(
        LegacyTransferError,
        match="already completed",
    ):
        raw(c, final)

    c.execute(
        "ROLLBACK TO SAVEPOINT completion_probe"
    )
    c.execute(
        "RELEASE SAVEPOINT completion_probe"
    )

    assert not marker_exists(c)
    assert count(c) == 0
    assert schema_fingerprint(c) == candidate

    assert raw(c, candidate) == (
        0 if empty else 1
    )


def test_completion_marker_unchanged_after_replay(v4):
    c = v4

    candidate = prepare(c, True)
    transferred, final = complete(c, candidate)

    original = tuple(c.execute(
        "SELECT * FROM "
        "legacy_permission_transfer_completion"
    ).fetchone())

    for attempt in range(5):
        with pytest.raises(
            LegacyTransferError,
            match="already completed",
        ):
            raw(c, final)

    actual = tuple(c.execute(
        "SELECT * FROM "
        "legacy_permission_transfer_completion"
    ).fetchone())

    assert actual == original
    assert count(c) == 0
    assert verify(c, final) is True


def test_committed_empty_completion_replay(v4):
    c = v4

    candidate = prepare(c, True)
    transferred, final = complete(c, candidate)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        LegacyTransferError,
        match="already completed",
    ):
        raw(c, final)

    assert verify(c, final) is True
    assert count(c) == 0

    assert c.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] == 4
