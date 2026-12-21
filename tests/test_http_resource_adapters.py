"""Real SQLite resource adapter and transaction tests."""

from types import SimpleNamespace
from uuid import uuid4

import pytest

from fastapi import HTTPException

from backend.database.migration_v5 import (
    install_v5_candidate_schema,
)

from backend.database.transactions import (
    read_transaction,
    write_transaction,
)

from backend.permissions.api_policy import (
    ResourceGuard,
    CredentialMode,
)

from backend.permissions.transaction_policy_guard import (
    execute_transaction_policy,
)

from backend.permissions import session_bound_permissions as sessions

from backend.documents import http_resource_adapters as adapters

from test_migration_v5_schema import v4


@pytest.fixture
def data():
    generator = v4.__wrapped__(
        SimpleNamespace(param=False)
    )
    c = next(generator)

    try:
        install_v5_candidate_schema(c)

        c.commit()

        admin = c.execute(
            "SELECT user_id FROM users WHERE role='01'"
        ).fetchone()[0]

        limited = c.execute(
            "SELECT user_id FROM users WHERE role='03'"
        ).fetchone()[0]

        yield c, admin, limited

    finally:
        generator.close()


@pytest.fixture
def dispatch(monkeypatch):
    """Use the real central transaction guard.

    HTTP parsing and session lookup are isolated here.
    Real resource engines and SQLite transactions remain active.
    """

    actors = {}

    def resolve(c, token):
        actor_id = actors.get(token)

        if actor_id is None:
            raise HTTPException(401)

        row = c.execute(
            "SELECT user_id,name,role,digest "
            "FROM users WHERE user_id=?",
            (actor_id,),
        ).fetchone()

        if row is None or row[3] == "!disabled":
            raise HTTPException(401)

        return dict(zip(
            ("user_id", "name", "role"),
            row[:3],
        ))

    monkeypatch.setattr(
        sessions,
        "resolve_current_actor",
        resolve,
    )

    def execute(request, connection, **kwargs):
        kwargs.pop("cookie_name")

        return execute_transaction_policy(
            connection,
            request.token,
            method=request.method,
            credential_mode=CredentialMode.COOKIE,
            **kwargs,
        )

    monkeypatch.setattr(
        adapters,
        "execute_http_policy",
        execute,
    )

    return actors


def request_for(dispatch, actor_id, method):
    token = uuid4().hex
    dispatch[token] = actor_id

    return SimpleNamespace(
        method=method,
        token=token,
    )


@pytest.mark.parametrize("query", [
    "",
    "ROOT",
    "root",
    "nonexistent",
    "SELECT * FROM records",
    "%",
    "_",
])
def test_real_admin_search(data, dispatch, query):
    c, admin, limited = data

    request = request_for(dispatch, admin, "GET")

    result = adapters.search_http_records(
        request,
        c,
        cookie_name="session",
        query=query,
    )

    assert set(result) == {"search", "navigation"}
    assert result["search"]["total"] >= 0

    assert not c.in_transaction

    if query == "":
        assert result["search"]["total"] == 2

    if query == "nonexistent":
        assert result["search"]["total"] == 0


@pytest.mark.parametrize("query", [
    "",
    "ROOT",
    "root",
    "%",
    "_",
])
def test_real_limited_default_deny(data, dispatch, query):
    c, admin, limited = data

    request = request_for(dispatch, limited, "GET")

    result = adapters.search_http_records(
        request,
        c,
        cookie_name="session",
        query=query,
    )

    assert result["search"]["total"] == 0
    assert not result["search"]["items"]
    assert not result["navigation"]
    assert not c.in_transaction


@pytest.mark.parametrize("offset,limit", [
    (0, 1),
    (0, 2),
    (1, 1),
    (2, 1),
    (100, 10),
])
def test_real_search_pagination(data, dispatch, offset, limit):
    c, admin, limited = data

    request = request_for(dispatch, admin, "GET")

    result = adapters.search_http_records(
        request,
        c,
        cookie_name="session",
        offset=offset,
        limit=limit,
    )

    page = result["search"]

    assert page["total"] == 2
    assert page["offset"] == offset
    assert page["limit"] == limit
    assert len(page["items"]) == min(
        limit, max(0, 2 - offset)
    )

    assert not c.in_transaction


@pytest.mark.parametrize("kwargs", [
    {"query": None},
    {"query": "x" * 257},
    {"query": "\x00"},
    {"offset": -1},
    {"offset": True},
    {"limit": 0},
    {"limit": 101},
    {"kind": "unknown"},
])
def test_invalid_search_input(data, dispatch, kwargs):
    c, admin, limited = data

    request = request_for(dispatch, admin, "GET")

    with pytest.raises(HTTPException) as error:
        adapters.search_http_records(
            request,
            c,
            cookie_name="session",
            **kwargs,
        )

    assert error.value.status_code == 400
    assert not c.in_transaction


@pytest.mark.parametrize("kind", [
    "topic",
    "document",
    "catalog",
    "image",
    "aircraft",
    "component",
])
def test_real_audited_creation(data, dispatch, kind):
    c, admin, limited = data

    request = request_for(dispatch, admin, "POST")

    code = "NEWROOT" if kind == "topic" else "ROOT"

    result = adapters.create_http_record(
        request,
        c,
        cookie_name="session",
        code=code,
        title="Candidate record",
        kind=kind,
    )

    record_id = result["record_id"]

    assert type(record_id) is int
    assert record_id > 2

    assert not c.in_transaction

    row = c.execute(
        "SELECT code,title,kind FROM records WHERE id=?",
        (record_id,),
    ).fetchone()

    assert tuple(row) == (
        code, "Candidate record", kind
    )

    audit = c.execute(
        "SELECT user_id,action,result FROM audit_logs "
        "WHERE target_type='record' AND target_id=?",
        (str(record_id),),
    ).fetchall()

    expected_action = (
        "TOPIC_CREATED"
        if kind == "topic"
        else "RECORD_CREATED"
    )

    assert [tuple(r) for r in audit] == [
        (admin, expected_action, "success")
    ]


@pytest.mark.parametrize("kind", [
    "topic",
    "document",
    "catalog",
    "image",
    "aircraft",
    "component",
])
def test_limited_write_rejected(data, dispatch, kind):
    c, admin, limited = data

    request = request_for(dispatch, limited, "POST")

    before = c.execute(
        "SELECT COUNT(*) FROM records"
    ).fetchone()[0]

    with pytest.raises(HTTPException) as error:
        adapters.create_http_record(
            request,
            c,
            cookie_name="session",
            code="ROOT",
            title="Unauthorized",
            kind=kind,
        )

    assert error.value.status_code == 403

    assert c.execute(
        "SELECT COUNT(*) FROM records"
    ).fetchone()[0] == before

    assert not c.in_transaction


def test_audit_failure_rolls_back(data, dispatch, monkeypatch):
    c, admin, limited = data

    request = request_for(dispatch, admin, "POST")

    from backend.documents import audited_creation

    before = tuple(c.execute(
        "SELECT * FROM records ORDER BY id"
    ))

    audit_before = c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0]

    def fail(*args, **kwargs):
        raise RuntimeError("PRIVATE INTERNAL DETAIL")

    monkeypatch.setattr(
        audited_creation,
        "log_event",
        fail,
    )

    with pytest.raises(HTTPException) as error:
        adapters.create_http_record(
            request,
            c,
            cookie_name="session",
            code="ROOT",
            title="Rollback candidate",
            kind="document",
        )

    assert error.value.status_code == 503
    assert error.value.detail == "Operation unavailable"

    assert tuple(c.execute(
        "SELECT * FROM records ORDER BY id"
    )) == before

    assert c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0] == audit_before

    assert not c.in_transaction


def test_search_failure_is_redacted(data, dispatch, monkeypatch):
    c, admin, limited = data

    request = request_for(dispatch, admin, "GET")

    def fail(*args, **kwargs):
        raise RuntimeError("PRIVATE INTERNAL DETAIL")

    monkeypatch.setattr(
        adapters,
        "atomic_search_with_navigation",
        fail,
    )

    with pytest.raises(HTTPException) as error:
        adapters.search_http_records(
            request,
            c,
            cookie_name="session",
        )

    assert error.value.status_code == 503
    assert error.value.detail == "Operation unavailable"
    assert not c.in_transaction


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_invalid_session(data, dispatch, method):
    c, admin, limited = data

    request = SimpleNamespace(
        method=method,
        token="invalid-session",
    )

    with pytest.raises(HTTPException) as error:
        if method == "GET":
            adapters.search_http_records(
                request, c, cookie_name="session"
            )
        else:
            adapters.create_http_record(
                request,
                c,
                cookie_name="session",
                code="ROOT",
                title="Invalid session",
                kind="document",
            )

    assert error.value.status_code == 401
    assert not c.in_transaction
