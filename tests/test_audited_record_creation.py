import json

from datetime import datetime, timezone

import pytest

from backend.audit.logger import log_event

from backend.database.migration_v5 import (
    install_v5_candidate_schema,
    verify_database_integrity,
)

from backend.database.transfer_completion import (
    complete_legacy_transfer,
)

from backend.database.legacy_write_freeze import (
    install_legacy_write_freeze,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

from backend.documents import audited_creation as module

from backend.documents.audited_creation import (
    create_audited_record,
)

from test_migration_v5_schema import v4


NOW = datetime(
    2026, 12, 2,
    tzinfo=timezone.utc,
)


@pytest.fixture
def candidate(v4):

    c = v4

    c.execute(
        "DELETE FROM user_permissions"
    )

    admin = c.execute(
        "SELECT user_id FROM users WHERE role='01'"
    ).fetchone()[0]

    limited = c.execute(
        "SELECT user_id FROM users WHERE role='03'"
    ).fetchone()[0]

    first = install_v5_candidate_schema(c)

    count, second = complete_legacy_transfer(
        c,
        expected_schema_sha256=first,
        now=NOW,
    )

    assert count == 0

    final = install_legacy_write_freeze(
        c,
        expected_schema_sha256=second,
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    return c, admin, limited, final


def state(c):

    return tuple(
        tuple(
            tuple(row)
            for row in c.execute(
                "SELECT * FROM main." + table
                + " ORDER BY rowid"
            )
        )
        for table in (
            "records",
            "record_identity_registry",
            "audit_logs",
            "user_permissions",
        )
    )


def make_record(c, admin, mode):

    if mode == "topic":

        return create_audited_record(
            c,
            admin,
            code="ROOT-01",
            title="Audit Topic",
            kind="topic",
        )

    if mode == "manual":

        return create_audited_record(
            c,
            admin,
            code="ROOT",
            title="Audit Document",
            kind="document",
            platform="TEST",
            part="PART-01",
            restricted=1,
        )

    return create_audited_record(
        c,
        admin,
        code="ROOT",
        title="Audit Upload",
        kind="document",
        filename="example.pdf",
        stored="a" * 32 + ".pdf",
    )


@pytest.mark.parametrize(
    "mode,action",
    [
        ("topic", "TOPIC_CREATED"),
        ("manual", "RECORD_CREATED"),
        ("upload", "FILE_UPLOADED"),
    ],
)
def test_creation_audit_success(
    candidate,
    mode,
    action,
):

    c, admin, limited, fingerprint = candidate

    previous = state(c)

    record_id = make_record(
        c, admin, mode
    )

    assert type(record_id) is int
    assert record_id > 0

    row = c.execute(
        "SELECT user_id,username,role,module,"
        "action,target_type,target_id,result,"
        "old_value,new_value,details "
        "FROM audit_logs WHERE target_id=?",
        (str(record_id),),
    ).fetchone()

    username = c.execute(
        "SELECT name FROM users WHERE user_id=?",
        (admin,),
    ).fetchone()[0]

    assert tuple(row[:9]) == (
        admin,
        username,
        "01",
        "documents",
        action,
        "record",
        str(record_id),
        "success",
        None,
    )

    values = json.loads(row[9])

    assert set(values) == {
        "code",
        "title",
        "kind",
        "platform",
        "part",
        "restricted",
    }

    assert values == module.creation_snapshot(
        c, record_id
    )

    if mode == "upload":

        assert row[10] == (
            "File uploaded successfully"
        )

        metadata = c.execute(
            "SELECT filename,stored "
            "FROM records WHERE id=?",
            (record_id,),
        ).fetchone()

        assert tuple(metadata) == (
            "example.pdf",
            "a" * 32 + ".pdf",
        )

        assert "example.pdf" not in row[9]

    else:
        assert row[10] == ""

    current = state(c)

    assert len(current[0]) == len(previous[0]) + 1
    assert len(current[1]) == len(previous[1]) + 1
    assert len(current[2]) == len(previous[2]) + 1
    assert current[3] == previous[3]

    assert schema_fingerprint(c) == fingerprint

    verify_database_integrity(c)


@pytest.mark.parametrize(
    "mode",
    ["topic", "manual", "upload"],
)
@pytest.mark.parametrize(
    "failure",
    [
        "before_audit",
        "after_audit",
        "missing_event",
        "wrong_target",
        "wrong_actor",
        "wrong_action",
        "wrong_snapshot",
        "wrong_details",
        "wrong_result",
    ],
)
def test_creation_audit_failure_rollback(
    candidate,
    monkeypatch,
    mode,
    failure,
):

    c, admin, limited, fingerprint = candidate

    previous = state(c)

    def faulty_logger(connection, **kwargs):

        if failure == "before_audit":
            raise RuntimeError("Injected audit failure")

        if failure == "missing_event":
            return "missing-event"

        if failure == "wrong_target":
            kwargs["target_id"] = "999999"

        if failure == "wrong_actor":
            kwargs["actor"] = None

        if failure == "wrong_action":
            kwargs["action"] = "WRONG_ACTION"

        if failure == "wrong_snapshot":
            kwargs["new_value"] = {
                "title": "Incorrect snapshot"
            }

        if failure == "wrong_details":
            kwargs["details"] = "Incorrect details"

        if failure == "wrong_result":
            kwargs["result"] = "failed"

        event_id = log_event(
            connection,
            **kwargs,
        )

        if failure == "after_audit":
            raise RuntimeError(
                "Injected post-audit failure"
            )

        return event_id

    with monkeypatch.context() as patch:

        patch.setattr(
            module,
            "log_event",
            faulty_logger,
        )

        with pytest.raises(RuntimeError):

            make_record(c, admin, mode)

    assert c.in_transaction
    assert state(c) == previous
    assert schema_fingerprint(c) == fingerprint

    # Verify that the failed operation did not
    # poison the caller transaction.
    record_id = make_record(
        c, admin, mode
    )

    assert type(record_id) is int

    verify_database_integrity(c)


@pytest.mark.parametrize(
    "mode",
    ["topic", "manual", "upload"],
)
def test_caller_rollback(
    candidate,
    mode,
):

    c, admin, limited, fingerprint = candidate

    previous = state(c)

    make_record(c, admin, mode)

    assert state(c) != previous

    c.rollback()
    c.execute("BEGIN IMMEDIATE")

    assert state(c) == previous

    verify_database_integrity(c)


@pytest.mark.parametrize(
    "mode",
    ["topic", "manual", "upload"],
)
def test_caller_commit(
    candidate,
    mode,
):

    c, admin, limited, fingerprint = candidate

    record_id = make_record(
        c, admin, mode
    )

    expected = state(c)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    assert state(c) == expected

    assert c.execute(
        "SELECT COUNT(*) FROM audit_logs "
        "WHERE target_id=?",
        (str(record_id),),
    ).fetchone()[0] == 1

    verify_database_integrity(c)


@pytest.mark.parametrize(
    "actor_case",
    [
        "limited",
        "viewer",
        "disabled",
        "deleted",
        "unknown",
        "invalid",
        "missing",
    ],
)
@pytest.mark.parametrize(
    "mode",
    ["topic", "manual", "upload"],
)
def test_invalid_actor_rejected(
    candidate,
    actor_case,
    mode,
):

    c, admin, limited, fingerprint = candidate

    actor_id = admin

    if actor_case == "limited":
        actor_id = limited

    elif actor_case == "viewer":

        c.execute(
            "UPDATE users SET role='02' "
            "WHERE user_id=?",
            (limited,),
        )

        actor_id = limited

    elif actor_case == "disabled":

        c.execute(
            "UPDATE users SET digest='!disabled' "
            "WHERE user_id=?",
            (admin,),
        )

    elif actor_case == "deleted":

        c.execute(
            "DELETE FROM users WHERE user_id=?",
            (admin,),
        )

    elif actor_case == "unknown":

        actor_id = (
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        )

    elif actor_case == "invalid":
        actor_id = "invalid"

    elif actor_case == "missing":
        actor_id = None

    previous = state(c)

    with pytest.raises((RuntimeError, ValueError)):

        make_record(
            c,
            actor_id,
            mode,
        )

    assert state(c) == previous
    assert c.in_transaction

    verify_database_integrity(c)


@pytest.mark.parametrize(
    "mode",
    ["topic", "manual", "upload"],
)
def test_database_audit_failure(
    candidate,
    mode,
):

    c, admin, limited, fingerprint = candidate

    c.execute(
        "CREATE TRIGGER test_audit_insert_failure "
        "BEFORE INSERT ON audit_logs "
        "BEGIN SELECT RAISE(ABORT,"
        "'Injected database audit failure'); END"
    )

    previous = state(c)

    with pytest.raises(Exception):

        make_record(
            c,
            admin,
            mode,
        )

    assert state(c) == previous

    c.execute(
        "DROP TRIGGER test_audit_insert_failure"
    )

    make_record(c, admin, mode)

    assert schema_fingerprint(c) == fingerprint

    verify_database_integrity(c)


def test_no_active_transaction(candidate):

    c, admin, limited, fingerprint = candidate

    previous = state(c)

    c.commit()

    with pytest.raises(RuntimeError):

        make_record(
            c, admin, "manual"
        )

    assert not c.in_transaction
    assert state(c) == previous


def test_existing_audit_history_preserved(candidate):

    c, admin, limited, fingerprint = candidate

    name = c.execute(
        "SELECT name FROM users WHERE user_id=?",
        (admin,),
    ).fetchone()[0]

    event_id = log_event(
        c,
        actor={"name": name, "role": "01"},
        module="documents",
        action="HISTORICAL_TEST_EVENT",
        target_type="record",
        target_id=1,
    )

    original = tuple(c.execute(
        "SELECT * FROM audit_logs WHERE event_id=?",
        (event_id,),
    ).fetchone())

    make_record(c, admin, "manual")
    make_record(c, admin, "upload")
    make_record(c, admin, "topic")

    current = tuple(c.execute(
        "SELECT * FROM audit_logs WHERE event_id=?",
        (event_id,),
    ).fetchone())

    assert current == original

    verify_database_integrity(c)
