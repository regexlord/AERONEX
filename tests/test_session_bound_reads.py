"""Session-bound reads and transaction coordination tests."""

import inspect
import threading

import pytest

from fastapi import HTTPException

from test_batch_authorization_v9 import candidate

from test_session_bound_permissions import (
    session_case,
    snapshot,
    grant,
    revoke,
    decisions,
    invalid_token,
    ORIGINS,
    TARGETS,
)

from backend.permissions import session_bound_reads as reads
from backend.permissions import session_bound_permissions as writes

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)

from backend.permissions.navigation import build_navigation

from backend.database.transactions import read_transaction


def record_ids(c):
    return tuple(
        row[0]
        for row in c.execute(
            "SELECT id FROM main.records ORDER BY id"
        )
    )


@pytest.mark.parametrize(
    "role",
    ("admin", "viewer", "limited"),
)
def test_session_read_matches_engine(session_case, role):

    c, admin, viewer, limited, manager, tokens, clock = session_case

    identities = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }

    ids = record_ids(c)

    with read_transaction(c):

        expected = authorize_records_v9(
            c, identities[role], ids
        )

        expected_navigation = build_navigation(
            c, identities[role]
        )

    assert reads.authorize_session_records(
        c, tokens[role], ids
    ) == expected

    assert reads.build_session_navigation(
        c, tokens[role]
    ) == expected_navigation

    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
def test_grant_revocation_visible_next_read(
    session_case, origin, scope, target
):

    c, admin, viewer, limited, manager, tokens, clock = session_case

    ids = record_ids(c)

    assert not any(
        reads.authorize_session_records(
            c, tokens["limited"], ids
        )
    )

    assert reads.build_session_navigation(
        c, tokens["limited"]
    ) == ()

    permission_id = grant(
        session_case, origin, scope, target
    )

    assert any(
        reads.authorize_session_records(
            c, tokens["limited"], ids
        )
    )

    assert reads.build_session_navigation(
        c, tokens["limited"]
    )

    revoke(session_case, origin, permission_id)

    assert not any(
        reads.authorize_session_records(
            c, tokens["limited"], ids
        )
    )

    assert reads.build_session_navigation(
        c, tokens["limited"]
    ) == ()

    assert not c.in_transaction


@pytest.mark.parametrize(
    "mode",
    (
        "empty",
        "malformed",
        "unknown",
        "revoked",
        "expired",
        "disabled",
    ),
)
@pytest.mark.parametrize("operation", ("records", "navigation"))
def test_invalid_session_read_rejected(
    session_case, mode, operation
):

    c = session_case[0]
    token = invalid_token(session_case, mode)

    before = snapshot(c)

    with pytest.raises(HTTPException) as error:

        if operation == "records":

            reads.authorize_session_records(
                c, token, record_ids(c)
            )

        else:

            reads.build_session_navigation(c, token)

    assert error.value.status_code == 401
    assert snapshot(c) == before
    assert not c.in_transaction


@pytest.mark.parametrize("mode", ("revoked", "expired"))
@pytest.mark.parametrize("operation", ("records", "navigation"))
def test_session_loss_before_result(
    session_case, monkeypatch, mode, operation
):

    c, admin, viewer, limited, manager, tokens, clock = session_case

    name = (
        "authorize_records_v9"
        if operation == "records"
        else "build_navigation"
    )

    original = getattr(reads, name)

    def interrupted(*args, **kwargs):

        result = original(*args, **kwargs)

        if mode == "revoked":
            manager.revoke(tokens["admin"])
        else:
            clock[0] += 30

        return result

    monkeypatch.setattr(reads, name, interrupted)

    with pytest.raises(HTTPException) as error:

        if operation == "records":

            reads.authorize_session_records(
                c, tokens["admin"], record_ids(c)
            )

        else:

            reads.build_session_navigation(
                c, tokens["admin"]
            )

    assert error.value.status_code == 401
    assert not c.in_transaction


@pytest.mark.parametrize("operation", ("records", "navigation"))
def test_read_operation_failure(
    session_case, monkeypatch, operation
):

    c, admin, viewer, limited, manager, tokens, clock = session_case

    name = (
        "authorize_records_v9"
        if operation == "records"
        else "build_navigation"
    )

    def interrupted(*args, **kwargs):
        raise RuntimeError("Injected read failure")

    monkeypatch.setattr(reads, name, interrupted)

    before = snapshot(c)

    with pytest.raises(
        RuntimeError,
        match="Injected read failure",
    ):

        if operation == "records":

            reads.authorize_session_records(
                c, tokens["admin"], record_ids(c)
            )

        else:

            reads.build_session_navigation(
                c, tokens["admin"]
            )

    assert snapshot(c) == before
    assert not c.in_transaction


def test_existing_transaction_preserved(session_case):

    c, admin, viewer, limited, manager, tokens, clock = session_case

    c.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            RuntimeError,
            match="Idle connection required",
        ):

            reads.authorize_session_records(
                c, tokens["admin"], record_ids(c)
            )

        with pytest.raises(
            RuntimeError,
            match="Idle connection required",
        ):

            reads.build_session_navigation(
                c, tokens["admin"]
            )

        assert c.in_transaction

    finally:

        c.rollback()


def test_demoted_admin_uses_current_role(session_case):

    c, admin, viewer, limited, manager, tokens, clock = session_case

    c.execute(
        "UPDATE main.users SET role='03' WHERE user_id=?",
        (admin,),
    )

    c.commit()

    assert not any(
        reads.authorize_session_records(
            c, tokens["admin"], record_ids(c)
        )
    )

    assert reads.build_session_navigation(
        c, tokens["admin"]
    ) == ()


def test_read_has_no_caller_identity():

    for function in (
        reads.authorize_session_records,
        reads.build_session_navigation,
    ):

        parameters = inspect.signature(function).parameters

        for forbidden in (
            "actor", "actor_id", "user_id", "role", "now"
        ):

            assert forbidden not in parameters


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
@pytest.mark.parametrize("operation", ("grant", "revoke"))
def test_concurrent_revocation_serialized(
    session_case,
    monkeypatch,
    origin,
    scope,
    target,
    operation,
):

    c, admin, viewer, limited, manager, tokens, clock = session_case

    started = threading.Event()
    finished = threading.Event()
    failures = []
    workers = []

    permission_id = None

    if operation == "revoke":

        permission_id = grant(
            session_case, origin, scope, target
        )

    name = (
        "grant_permission_by_identity"
        if operation == "grant"
        else "revoke_permission"
    )

    original = getattr(writes, name)

    def revoke_worker():

        started.set()

        try:
            manager.revoke(tokens["admin"])
        except BaseException as error:
            failures.append(error)
        finally:
            finished.set()

    def interrupted(*args, **kwargs):

        result = original(*args, **kwargs)

        worker = threading.Thread(
            target=revoke_worker,
            daemon=True,
        )

        workers.append(worker)
        worker.start()

        assert started.wait(5)

        # External revocation must wait for coordination.
        assert not finished.wait(0.05)

        return result

    monkeypatch.setattr(writes, name, interrupted)

    try:

        if operation == "grant":

            grant(session_case, origin, scope, target)

        else:

            revoke(
                session_case, origin, permission_id
            )

    finally:

        for worker in workers:
            worker.join(timeout=5)

    assert len(workers) == 1
    assert not workers[0].is_alive()
    assert finished.is_set()
    assert not failures
    assert not c.in_transaction

    assert manager.resolve(
        tokens["admin"], touch=False
    ) is None

    assert any(decisions(session_case)) == (
        operation == "grant"
    )

    with pytest.raises(HTTPException) as error:

        reads.authorize_session_records(
            c, tokens["admin"], record_ids(c)
        )

    assert error.value.status_code == 401


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", TARGETS)
@pytest.mark.parametrize("operation", ("grant", "revoke"))
def test_actual_commit_failure_rolls_back(
    session_case,
    monkeypatch,
    origin,
    scope,
    target,
    operation,
):

    c, admin, viewer, limited, manager, tokens, clock = session_case

    permission_id = None

    if operation == "revoke":

        permission_id = grant(
            session_case, origin, scope, target
        )

    before = snapshot(c)

    # A deferred foreign-key violation is accepted during
    # the transaction but rejected by SQLite at commit.
    c.execute(
        "CREATE TABLE commit_failure_probe ("
        "id INTEGER PRIMARY KEY,"
        "department_id TEXT NOT NULL,"
        "FOREIGN KEY(department_id) "
        "REFERENCES departments(department_id) "
        "DEFERRABLE INITIALLY DEFERRED)"
    )

    c.commit()

    name = (
        "grant_permission_by_identity"
        if operation == "grant"
        else "revoke_permission"
    )

    original = getattr(writes, name)
    injected = []

    def interrupted(*args, **kwargs):

        result = original(*args, **kwargs)

        c.execute(
            "INSERT INTO commit_failure_probe "
            "(id,department_id) VALUES (?,?)",
            (
                1,
                "ffffffff-ffff-4fff-8fff-ffffffffffff",
            ),
        )

        injected.append(True)

        return result

    monkeypatch.setattr(writes, name, interrupted)

    with pytest.raises(Exception) as error:

        if operation == "grant":

            grant(session_case, origin, scope, target)

        else:

            revoke(
                session_case, origin, permission_id
            )

    assert injected == [True]

    # Accept wrapped transaction errors only when the
    # exception chain identifies the FK commit failure.
    chain = []
    current = error.value

    while current is not None and id(current) not in chain:

        chain.append(id(current))

        if "FOREIGN KEY" in str(current).upper():
            break

        current = current.__cause__ or current.__context__

    assert current is not None
    assert "FOREIGN KEY" in str(current).upper()

    assert not c.in_transaction
    assert snapshot(c) == before

    assert c.execute(
        "SELECT COUNT(*) FROM commit_failure_probe"
    ).fetchone()[0] == 0

    assert any(decisions(session_case)) == (
        operation == "revoke"
    )

    assert not c.execute(
        "PRAGMA main.foreign_key_check"
    ).fetchall()

    # Verify the session coordination lock was released.
    released = threading.Event()

    def check_lock():

        with manager.coordination():
            released.set()

    worker = threading.Thread(
        target=check_lock,
        daemon=True,
    )

    worker.start()
    worker.join(timeout=5)

    assert released.is_set()
    assert not worker.is_alive()
