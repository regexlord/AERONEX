import uuid

import pytest

from fastapi import APIRouter, FastAPI, Request
from fastapi.testclient import TestClient

from backend.database.provider import sqlite3
from backend.authentication.sessions import SessionManager
from backend.permissions import session_bound_permissions as sessions
from backend.permissions.api_policy import ResourceGuard
from backend.permissions.http_policy_enforcement import (
    execute_http_policy,
)

COOKIE = "aeronex_test_session"

LAYOUTS = (
    "flat",
    "nested",
    "include_prefix",
    "explicit_path",
)


@pytest.fixture
def environment(monkeypatch, request):
    c = sqlite3.connect(":memory:", check_same_thread=False)
    c.execute("PRAGMA foreign_keys=ON")

    c.execute("""
        CREATE TABLE users (
            user_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            role TEXT NOT NULL,
            digest TEXT NOT NULL
        )
    """)

    c.execute("""
        CREATE TABLE effects (
            value TEXT NOT NULL
        )
    """)

    identities = {
        role: str(uuid.uuid4())
        for role in ("01", "02", "03")
    }

    for role, identity in identities.items():
        c.execute(
            "INSERT INTO users VALUES (?,?,?,?)",
            (identity, "user_" + role, role, "test-digest"),
        )

    c.commit()

    clock = [100.0]

    manager = SessionManager(
        idle_timeout=10,
        absolute_timeout=30,
        clock=lambda: clock[0],
    )

    monkeypatch.setattr(
        sessions, "session_manager", manager
    )

    tokens = {
        role: manager.create(identity)
        for role, identity in identities.items()
    }

    layout = request.param

    app = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    router = APIRouter(
        prefix="/api" if layout == "flat" else ""
    )

    prefix = "/api" if layout == "explicit_path" else ""

    @router.get(prefix + "/me")
    def me(request: Request):
        return execute_http_policy(
            request,
            c,
            route_template="/api/me",
            cookie_name=COOKIE,
            operation=lambda db, actor: {
                "role": actor["role"],
                "user_id": actor["user_id"],
            },
        )

    @router.post(prefix + "/users")
    def write(request: Request):
        def operation(db, actor):
            db.execute(
                "INSERT INTO effects VALUES (?)",
                (actor["user_id"],),
            )
            return {"ok": True}

        return execute_http_policy(
            request,
            c,
            route_template="/api/users",
            cookie_name=COOKIE,
            operation=operation,
        )

    @router.get(prefix + "/secure-files/{record_id}/download")
    def download(record_id: int, request: Request):
        def resource_check(db, actor):
            return (
                record_id == 7
                and actor["role"] in ("01", "02")
            )

        return execute_http_policy(
            request,
            c,
            route_template=(
                "/api/secure-files/{record_id}/download"
            ),
            cookie_name=COOKIE,
            resource_guard=ResourceGuard.FILE,
            resource_check=resource_check,
            operation=lambda db, actor: {
                "record_id": record_id,
                "role": actor["role"],
            },
        )

    if layout == "nested":
        outer = APIRouter(prefix="/api")
        outer.include_router(router)
        app.include_router(outer)
    elif layout == "include_prefix":
        app.include_router(router, prefix="/api")
    else:
        app.include_router(router)

    try:
        with TestClient(app) as client:
            yield client, c, manager, identities, tokens, clock
    finally:
        manager.clear()
        c.close()


def cookie_headers(token):
    return {"cookie": COOKIE + "=" + token}


def bearer_headers(token):
    return {"authorization": "Bearer " + token}


@pytest.mark.parametrize(
    "environment", LAYOUTS, indirect=True
)
@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_included_router_authentication(environment, role):
    client, c, manager, ids, tokens, clock = environment

    response = client.get(
        "/api/me",
        headers=cookie_headers(tokens[role]),
    )

    assert response.status_code == 200
    assert response.json() == {
        "role": role,
        "user_id": ids[role],
    }


@pytest.mark.parametrize(
    "environment", LAYOUTS, indirect=True
)
@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_included_router_write(environment, role):
    client, c, manager, ids, tokens, clock = environment

    response = client.post(
        "/api/users",
        headers=cookie_headers(tokens[role]),
    )

    assert response.status_code == (
        200 if role == "01" else 403
    )

    assert c.execute(
        "SELECT COUNT(*) FROM effects"
    ).fetchone()[0] == (
        1 if role == "01" else 0
    )

    assert not c.in_transaction


@pytest.mark.parametrize(
    "environment", LAYOUTS, indirect=True
)
@pytest.mark.parametrize("role", ["01", "02", "03"])
@pytest.mark.parametrize("record_id", [7, 8])
def test_bearer_resource_transaction(
    environment, role, record_id
):
    client, c, manager, ids, tokens, clock = environment

    response = client.get(
        f"/api/secure-files/{record_id}/download",
        headers=bearer_headers(tokens[role]),
    )

    allowed = (
        record_id == 7 and role in ("01", "02")
    )

    assert response.status_code == (
        200 if allowed else 403
    )

    if allowed:
        assert response.json() == {
            "record_id": record_id,
            "role": role,
        }
    else:
        assert response.json() == {
            "detail": "Access denied",
        }

    assert not c.in_transaction


@pytest.mark.parametrize(
    "environment", LAYOUTS, indirect=True
)
@pytest.mark.parametrize("state", [
    "revoked", "expired", "disabled", "deleted",
])
def test_bearer_stale_session(environment, state):
    client, c, manager, ids, tokens, clock = environment

    if state == "revoked":
        manager.revoke(tokens["01"])
    elif state == "expired":
        clock[0] += 10
    elif state == "disabled":
        c.execute(
            "UPDATE users SET digest='!disabled' "
            "WHERE user_id=?",
            (ids["01"],),
        )
        c.commit()
    else:
        c.execute(
            "DELETE FROM users WHERE user_id=?",
            (ids["01"],),
        )
        c.commit()

    response = client.get(
        "/api/secure-files/7/download",
        headers=bearer_headers(tokens["01"]),
    )

    assert response.status_code == 401
    assert response.json() == {
        "detail": "Authentication required",
    }


@pytest.mark.parametrize(
    "environment", LAYOUTS, indirect=True
)
@pytest.mark.parametrize("mode", [
    "cookie_only", "both", "missing", "query_token",
])
def test_bearer_credential_isolation(environment, mode):
    client, c, manager, ids, tokens, clock = environment

    token = tokens["01"]
    headers = {}
    params = {}

    if mode == "cookie_only":
        headers = cookie_headers(token)
    elif mode == "both":
        headers = {
            **cookie_headers(token),
            **bearer_headers(token),
        }
    elif mode == "query_token":
        headers = bearer_headers(token)
        params = {"token": token}

    response = client.get(
        "/api/secure-files/7/download",
        headers=headers,
        params=params,
    )

    assert response.status_code == 401


@pytest.mark.parametrize(
    "environment", LAYOUTS, indirect=True
)
@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_generated_token_compatibility(environment, role):
    client, c, manager, ids, tokens, clock = environment

    token = tokens[role]

    response = client.get(
        "/api/me",
        headers=cookie_headers(token),
    )

    assert response.status_code == 200

    response = client.get(
        "/api/secure-files/7/download",
        headers=bearer_headers(token),
    )

    assert response.status_code == (
        403 if role == "03" else 200
    )
