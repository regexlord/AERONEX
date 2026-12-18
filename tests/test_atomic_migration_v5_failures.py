import pytest

from backend.database import atomic_migration_v5 as migration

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


class InjectedFailure(RuntimeError):
    pass


CHECKPOINTS = (
    ("install_v5_candidate_schema", 1),
    ("complete_legacy_transfer", 1),
    ("install_legacy_write_freeze", 1),
    ("verify_transfer_completion", 1),
    ("verify_legacy_freeze", 1),
    ("verify_record_identity_registry", 1),
    ("verify_permission_references", 1),
    ("verify_database_integrity", 1),
    ("verify_schema_fingerprint", 1),
    ("verify_schema_fingerprint", 2),
    ("require_v4_source", 2),
)


def prepare(c, fingerprint):

    return migration.prepare_atomic_v5_candidate(
        c,
        expected_source_schema_sha256=fingerprint,
        now=NOW,
    )


def assert_v4_restored(c, previous, fingerprint):

    assert c.in_transaction

    assert database_state(c) == previous

    assert schema_fingerprint(c) == fingerprint

    assert c.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] == 4

    assert c.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] == 1

    assert c.execute(
        "PRAGMA main.integrity_check"
    ).fetchone()[0] == "ok"

    assert c.execute(
        "PRAGMA main.foreign_key_check"
    ).fetchall() == []


def assert_retry_success(c, fingerprint, admin, limited, empty):

    result = prepare(c, fingerprint)

    assert c.in_transaction
    assert result.source_version == 4
    assert result.candidate_version == 5
    assert result.schema_published is False

    assert result.transferred_permissions == (
        0 if empty else 1
    )

    assert result.final_schema_sha256 == schema_fingerprint(c)

    verify_transfer_completion(
        c,
        expected_schema_sha256=result.final_schema_sha256,
    )

    verify_legacy_freeze(
        c,
        expected_schema_sha256=result.final_schema_sha256,
    )

    assert authorize_record_v3(
        c, admin, 2, now=NOW
    )

    assert authorize_record_v3(
        c, limited, 2, now=NOW
    ) is (not empty)

    assert not authorize_record_v3(
        c, limited, 1, now=NOW
    )

    assert c.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] == 4


@pytest.mark.parametrize(
    "checkpoint,occurrence",
    CHECKPOINTS,
)
@pytest.mark.parametrize(
    "timing",
    ("BEFORE", "AFTER"),
)
def test_extended_failure_matrix(
    source,
    monkeypatch,
    checkpoint,
    occurrence,
    timing,
):

    c, admin, limited, empty = source

    # An existing caller-owned modification must survive
    # every failed candidate migration.

    c.execute(
        "UPDATE records SET title=? WHERE id=2",
        ("Preserved caller transaction",),
    )

    previous = database_state(c)
    fingerprint = schema_fingerprint(c)

    original = getattr(migration, checkpoint)

    calls = 0
    injected = 0

    def fault(*args, **kwargs):

        nonlocal calls, injected

        calls += 1

        selected = calls == occurrence

        if selected and timing == "BEFORE":

            injected += 1

            raise InjectedFailure(
                checkpoint + ":" + timing
            )

        result = original(*args, **kwargs)

        if selected and timing == "AFTER":

            injected += 1

            raise InjectedFailure(
                checkpoint + ":" + timing
            )

        return result

    with monkeypatch.context() as patch:

        patch.setattr(
            migration,
            checkpoint,
            fault,
        )

        with pytest.raises(
            InjectedFailure,
            match=checkpoint + ":" + timing,
        ):

            prepare(c, fingerprint)

    assert injected == 1

    assert calls == occurrence

    assert_v4_restored(
        c, previous, fingerprint
    )

    assert c.execute(
        "SELECT title FROM records WHERE id=2"
    ).fetchone()[0] == "Preserved caller transaction"

    assert_retry_success(
        c, fingerprint, admin, limited, empty
    )

    assert c.execute(
        "SELECT title FROM records WHERE id=2"
    ).fetchone()[0] == "Preserved caller transaction"


@pytest.mark.parametrize(
    "exception_type",
    (KeyboardInterrupt, SystemExit),
)
@pytest.mark.parametrize(
    "checkpoint",
    (
        "install_v5_candidate_schema",
        "complete_legacy_transfer",
        "install_legacy_write_freeze",
    ),
)
def test_base_exception_rollback(
    source,
    monkeypatch,
    exception_type,
    checkpoint,
):

    c, admin, limited, empty = source

    previous = database_state(c)
    fingerprint = schema_fingerprint(c)

    original = getattr(migration, checkpoint)

    injected = 0

    def interrupt(*args, **kwargs):

        nonlocal injected

        original(*args, **kwargs)

        injected += 1

        raise exception_type("Synthetic interruption")

    with monkeypatch.context() as patch:

        patch.setattr(
            migration,
            checkpoint,
            interrupt,
        )

        with pytest.raises(
            exception_type,
            match="Synthetic interruption",
        ):

            prepare(c, fingerprint)

    assert injected == 1

    assert_v4_restored(
        c, previous, fingerprint
    )

    assert_retry_success(
        c, fingerprint, admin, limited, empty
    )


def test_repeated_failures_same_connection(
    source,
    monkeypatch,
):

    c, admin, limited, empty = source

    previous = database_state(c)
    fingerprint = schema_fingerprint(c)

    for checkpoint in (
        "install_v5_candidate_schema",
        "complete_legacy_transfer",
        "install_legacy_write_freeze",
        "verify_permission_references",
        "verify_database_integrity",
    ):

        original = getattr(migration, checkpoint)

        def fail(*args, **kwargs):

            original(*args, **kwargs)

            raise InjectedFailure(checkpoint)

        with monkeypatch.context() as patch:

            patch.setattr(
                migration,
                checkpoint,
                fail,
            )

            with pytest.raises(
                InjectedFailure,
                match=checkpoint,
            ):

                prepare(c, fingerprint)

        assert_v4_restored(
            c, previous, fingerprint
        )

    assert_retry_success(
        c, fingerprint, admin, limited, empty
    )


def test_nested_caller_savepoint_preserved(
    source,
    monkeypatch,
):

    c, admin, limited, empty = source

    baseline = database_state(c)
    fingerprint = schema_fingerprint(c)

    c.execute(
        "SAVEPOINT external_caller"
    )

    c.execute(
        "UPDATE records SET title=? WHERE id=2",
        ("Nested caller change",),
    )

    previous = database_state(c)

    original = migration.install_legacy_write_freeze

    def fail(*args, **kwargs):

        original(*args, **kwargs)

        raise InjectedFailure("Nested migration failure")

    with monkeypatch.context() as patch:

        patch.setattr(
            migration,
            "install_legacy_write_freeze",
            fail,
        )

        with pytest.raises(
            InjectedFailure,
            match="Nested migration failure",
        ):

            prepare(c, fingerprint)

    assert_v4_restored(
        c, previous, fingerprint
    )

    c.execute(
        "ROLLBACK TO SAVEPOINT external_caller"
    )

    c.execute(
        "RELEASE SAVEPOINT external_caller"
    )

    assert_v4_restored(
        c, baseline, fingerprint
    )

    assert_retry_success(
        c, fingerprint, admin, limited, empty
    )


def test_success_then_outer_rollback(
    source,
):

    c, admin, limited, empty = source

    previous = database_state(c)
    fingerprint = schema_fingerprint(c)

    assert_retry_success(
        c, fingerprint, admin, limited, empty
    )

    c.rollback()

    assert not c.in_transaction

    assert database_state(c) == previous

    c.execute("BEGIN IMMEDIATE")

    assert_v4_restored(
        c, previous, fingerprint
    )

    assert_retry_success(
        c, fingerprint, admin, limited, empty
    )
