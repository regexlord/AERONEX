from contextlib import contextmanager

import pytest

from fastapi import HTTPException

from backend.s1000d import session_services as service


class Connection:

    def __init__(self, active=False):
        self.in_transaction = active


@pytest.fixture
def environment(monkeypatch):

    connection = Connection()
    events = []
    actors = [
        {"user_id": "synthetic-admin", "role": "01"},
        {"user_id": "synthetic-admin", "role": "01"},
    ]

    @contextmanager
    def transaction(conn):

        assert conn is connection
        assert not conn.in_transaction

        conn.in_transaction = True
        events.append("transaction")

        try:
            yield
            events.append("commit")
        except BaseException:
            events.append("rollback")
            raise
        finally:
            conn.in_transaction = False

    @contextmanager
    def coordination():

        events.append("lock")

        try:
            yield
        finally:
            events.append("unlock")

    def resolve(conn, token):

        assert conn is connection
        assert conn.in_transaction

        events.append("resolve")

        if token != "synthetic-token":
            raise HTTPException(401)

        return actors.pop(0)

    monkeypatch.setattr(
        service, "read_transaction", transaction
    )

    monkeypatch.setattr(
        service.sessions.session_manager,
        "coordination",
        coordination,
    )

    monkeypatch.setattr(
        service.sessions,
        "resolve_current_actor",
        resolve,
    )

    return connection, events, actors


OPERATIONS = (
    (
        "list_session_modules",
        "repository",
        "list_modules",
        (),
    ),
    (
        "list_session_revisions",
        "repository",
        "list_revisions",
        ("module-id",),
    ),
    (
        "get_session_revision",
        "revision",
        "get_revision",
        ("revision-id",),
    ),
    (
        "get_session_revision_xml",
        "repository",
        "get_revision_xml",
        ("revision-id",),
    ),
)


@pytest.mark.parametrize(
    "name,owner,target,args", OPERATIONS
)
def test_admin_read(
    environment, monkeypatch,
    name, owner, target, args
):

    connection, events, actors = environment

    def operation(conn, *values):

        assert conn is connection
        assert conn.in_transaction
        assert values == args

        events.append("operation")
        return "protected-result"

    monkeypatch.setattr(
        getattr(service, owner), target, operation
    )

    result = getattr(service, name)(
        connection, "synthetic-token", *args
    )

    assert result == "protected-result"

    assert events == [
        "transaction",
        "lock",
        "resolve",
        "operation",
        "resolve",
        "commit",
        "unlock",
    ]

    assert not connection.in_transaction


@pytest.mark.parametrize(
    "name,owner,target,args", OPERATIONS
)
@pytest.mark.parametrize("role", ["02", "03", "invalid"])
def test_non_admin_denied(
    environment, monkeypatch,
    name, owner, target, args, role
):

    connection, events, actors = environment

    actors[0]["role"] = role

    def forbidden(*values):
        pytest.fail("Unauthorized operation executed")

    monkeypatch.setattr(
        getattr(service, owner), target, forbidden
    )

    with pytest.raises(HTTPException) as error:

        getattr(service, name)(
            connection, "synthetic-token", *args
        )

    assert error.value.status_code == 403
    assert "rollback" in events
    assert not connection.in_transaction


@pytest.mark.parametrize(
    "name,owner,target,args", OPERATIONS
)
@pytest.mark.parametrize(
    "token", [None, "", "unknown"]
)
def test_invalid_token(
    environment, monkeypatch,
    name, owner, target, args, token
):

    connection, events, actors = environment

    def forbidden(*values):
        pytest.fail("Invalid session reached repository")

    monkeypatch.setattr(
        getattr(service, owner), target, forbidden
    )

    with pytest.raises(HTTPException) as error:

        getattr(service, name)(
            connection, token, *args
        )

    assert error.value.status_code == 401
    assert not connection.in_transaction


@pytest.mark.parametrize(
    "name,owner,target,args", OPERATIONS
)
def test_role_change_before_result(
    environment, monkeypatch,
    name, owner, target, args
):

    connection, events, actors = environment

    actors[1]["role"] = "02"

    monkeypatch.setattr(
        getattr(service, owner),
        target,
        lambda *values: "protected-result",
    )

    with pytest.raises(HTTPException) as error:

        getattr(service, name)(
            connection, "synthetic-token", *args
        )

    assert error.value.status_code == 403
    assert "rollback" in events
    assert not connection.in_transaction


@pytest.mark.parametrize(
    "name,owner,target,args", OPERATIONS
)
def test_operation_failure(
    environment, monkeypatch,
    name, owner, target, args
):

    connection, events, actors = environment

    def fail(*values):
        raise RuntimeError("Synthetic repository failure")

    monkeypatch.setattr(
        getattr(service, owner), target, fail
    )

    with pytest.raises(
        RuntimeError,
        match="Synthetic repository failure"
    ):

        getattr(service, name)(
            connection, "synthetic-token", *args
        )

    assert "rollback" in events
    assert not connection.in_transaction


@pytest.mark.parametrize(
    "name,owner,target,args", OPERATIONS
)
def test_existing_transaction_preserved(
    environment, name, owner, target, args
):

    connection, events, actors = environment

    connection.in_transaction = True

    with pytest.raises(
        RuntimeError,
        match="Idle connection required"
    ):

        getattr(service, name)(
            connection, "synthetic-token", *args
        )

    assert connection.in_transaction
    assert not events


@pytest.mark.parametrize(
    "name,owner,target,args", OPERATIONS
)
def test_missing_connection(
    name, owner, target, args
):

    with pytest.raises(ValueError):

        getattr(service, name)(
            None, "synthetic-token", *args
        )
