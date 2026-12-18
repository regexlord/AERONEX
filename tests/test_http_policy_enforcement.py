import uuid
from types import SimpleNamespace

import pytest

from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from starlette.requests import Request as StarletteRequest

from backend.database.provider import sqlite3
from backend.authentication.sessions import SessionManager

from backend.permissions import (
    session_bound_permissions as sessions,
)

from backend.permissions.api_policy import (
    CredentialMode,
    ResourceGuard,
)

from backend.permissions.http_policy_enforcement import (
    extract_http_credentials,
    execute_http_policy,
)

COOKIE = "aeronex_test_session"
TOKEN = "Valid_test_token-123"


def make_request(
    headers=(),
    query=b"",
    method="GET",
    route="/api/me",
):
    scope = {
        "type": "http",
        "method": method,
        "path": route or "/",
        "query_string": query,
        "headers": [
            (name.lower().encode("ascii"), value.encode("latin1"))
            for name, value in headers
        ],
    }

    if route is not None:
        scope["route"] = SimpleNamespace(path=route)

    return StarletteRequest(scope)


def extract(request, mode):
    return extract_http_credentials(
        request,
        credential_mode=mode,
        cookie_name=COOKIE,
    )


def assert_status(status, callback):
    with pytest.raises(HTTPException) as caught:
        callback()

    assert caught.value.status_code == status

    return caught.value


@pytest.mark.parametrize("token", [
    "abc",
    "A123",
    "a_b-c",
    "a.b.c",
    "abc~def",
    "abc+def",
    "abc/def",
    "abc=",
    "abc==",
    "a" * 512,
])
def test_valid_cookie(token):
    request = make_request([
        ("cookie", COOKIE + "=" + token),
    ])

    assert extract(
        request,
        CredentialMode.COOKIE,
    ) == token


@pytest.mark.parametrize("scheme", [
    "Bearer", "bearer", "BEARER", "bEaReR",
])
def test_valid_bearer(scheme):
    request = make_request([
        ("authorization", scheme + " " + TOKEN),
    ])

    assert extract(
        request,
        CredentialMode.BEARER,
    ) == TOKEN


@pytest.mark.parametrize("mode", [
    CredentialMode.COOKIE,
    CredentialMode.BEARER,
])
def test_missing_credentials(mode):
    assert_status(
        401,
        lambda: extract(make_request(), mode),
    )


@pytest.mark.parametrize("value", [
    "",
    "Bearer",
    "Bearer ",
    "Bearer  abc",
    "Bearer\tabc",
    "Basic abc",
    "Bearer abc def",
    "Bearer abc, Bearer def",
    "Bearer abc\n",
    "Bearer abc\r",
    "Bearer abc;",
    "Bearer abc===",
    "Bearer " + "a" * 513,
    "Bearer abc\x00",
    "Bearer caf\xe9",
])
def test_invalid_bearer(value):
    request = make_request([
        ("authorization", value),
    ])

    assert_status(
        401,
        lambda: extract(
            request,
            CredentialMode.BEARER,
        ),
    )


@pytest.mark.parametrize("value", [
    "",
    "abc def",
    '"abc"',
    "abc,def",
    "abc===",
    "abc\x00",
    "abc\tdef",
    "a" * 513,
    "caf\xe9",
])
def test_invalid_cookie(value):
    request = make_request([
        ("cookie", COOKIE + "=" + value),
    ])

    assert_status(
        401,
        lambda: extract(
            request,
            CredentialMode.COOKIE,
        ),
    )


@pytest.mark.parametrize("second", [
    TOKEN,
    "different",
    "",
])
def test_duplicate_bearer(second):
    request = make_request([
        ("authorization", "Bearer " + TOKEN),
        ("authorization", "Bearer " + second),
    ])

    assert_status(
        401,
        lambda: extract(
            request,
            CredentialMode.BEARER,
        ),
    )


@pytest.mark.parametrize("separate_headers", [False, True])
@pytest.mark.parametrize("second", [
    TOKEN,
    "different",
    "",
])
def test_duplicate_cookie(separate_headers, second):
    first = COOKIE + "=" + TOKEN
    other = COOKIE + "=" + second

    headers = (
        [("cookie", first), ("cookie", other)]
        if separate_headers
        else [("cookie", first + "; " + other)]
    )

    assert_status(
        401,
        lambda: extract(
            make_request(headers),
            CredentialMode.COOKIE,
        ),
    )


@pytest.mark.parametrize("mode", [
    CredentialMode.COOKIE,
    CredentialMode.BEARER,
])
@pytest.mark.parametrize("bearer", [
    TOKEN,
    "different",
])
def test_conflicting_credentials(mode, bearer):
    request = make_request([
        ("cookie", COOKIE + "=" + TOKEN),
        ("authorization", "Bearer " + bearer),
    ])

    assert_status(
        401,
        lambda: extract(request, mode),
    )


@pytest.mark.parametrize("mode", [
    CredentialMode.COOKIE,
    CredentialMode.BEARER,
])
@pytest.mark.parametrize("key", [
    "token",
    "access_token",
    "session_token",
    "session",
    "authorization",
    "bearer",
    "auth_token",
    "api_key",
    "apikey",
    "sid",
    COOKIE,
    "TOKEN",
    "%74oken",
    "%20token%20",
])
def test_query_credentials_rejected(mode, key):
    headers = (
        [("cookie", COOKIE + "=" + TOKEN)]
        if mode is CredentialMode.COOKIE
        else [("authorization", "Bearer " + TOKEN)]
    )

    request = make_request(
        headers,
        query=(key + "=secret").encode("ascii"),
    )

    assert_status(
        401,
        lambda: extract(request, mode),
    )


@pytest.mark.parametrize("mode", [
    CredentialMode.COOKIE,
    CredentialMode.BEARER,
])
def test_normal_query_allowed(mode):
    headers = (
        [("cookie", COOKIE + "=" + TOKEN)]
        if mode is CredentialMode.COOKIE
        else [("authorization", "Bearer " + TOKEN)]
    )

    request = make_request(
        headers,
        query=b"q=aircraft&limit=20",
    )

    assert extract(request, mode) == TOKEN


@pytest.mark.parametrize("mode", [
    None, True, "COOKIE", "BEARER", CredentialMode.NONE,
])
def test_invalid_credential_mode(mode):
    assert_status(
        401,
        lambda: extract(make_request(), mode),
    )


@pytest.mark.parametrize("name", [
    None, "", True, "bad name", "bad;name",
    "bad=name", "a" * 129,
])
def test_invalid_cookie_configuration(name):
    assert_status(
        503,
        lambda: extract_http_credentials(
            make_request(),
            credential_mode=CredentialMode.COOKIE,
            cookie_name=name,
        ),
    )


def test_unrelated_cookie_allowed():
    request = make_request([
        ("cookie", "theme=dark; " + COOKIE + "=" + TOKEN),
    ])

    assert extract(
        request,
        CredentialMode.COOKIE,
    ) == TOKEN


def test_unrelated_cookie_with_bearer():
    request = make_request([
        ("cookie", "theme=dark"),
        ("authorization", "Bearer " + TOKEN),
    ])

    assert extract(
        request,
        CredentialMode.BEARER,
    ) == TOKEN


def test_cookie_mode_rejects_bearer():
    request = make_request([
        ("authorization", "Bearer " + TOKEN),
    ])

    assert_status(
        401,
        lambda: extract(
            request,
            CredentialMode.COOKIE,
        ),
    )


def test_bearer_mode_rejects_cookie():
    request = make_request([
        ("cookie", COOKIE + "=" + TOKEN),
    ])

    assert_status(
        401,
        lambda: extract(
            request,
            CredentialMode.BEARER,
        ),
    )


def test_oversized_cookie_header():
    request = make_request([
        ("cookie", "other=" + "a" * 16385),
    ])

    assert_status(
        401,
        lambda: extract(
            request,
            CredentialMode.COOKIE,
        ),
    )


@pytest.fixture
def environment(monkeypatch):
    connection = sqlite3.connect(
        ":memory:",
        check_same_thread=False,
    )

    connection.execute("PRAGMA foreign_keys=ON")

    connection.execute("""
        CREATE TABLE users (
            user_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            role TEXT NOT NULL,
            digest TEXT NOT NULL
        )
    """)

    connection.execute("""
        CREATE TABLE effects (
            value TEXT NOT NULL
        )
    """)

    identities = {}

    for role in ("01", "02", "03"):
        identity = str(uuid.uuid4())
        identities[role] = identity

        connection.execute(
            "INSERT INTO users VALUES (?,?,?,?)",
            (identity, "user_" + role, role, "test-digest"),
        )

    connection.commit()

    clock = [100.0]

    manager = SessionManager(
        idle_timeout=10,
        absolute_timeout=30,
        clock=lambda: clock[0],
    )

    monkeypatch.setattr(
        sessions,
        "session_manager",
        manager,
    )

    tokens = {
        role: manager.create(identity)
        for role, identity in identities.items()
    }

    app = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.get("/api/me")
    def me(request: Request):
        return execute_http_policy(
            request,
            connection,
            route_template="/api/me",
            cookie_name=COOKIE,
            operation=lambda c, actor: {
                "role": actor["role"],
                "user_id": actor["user_id"],
            },
        )

    @app.post("/api/users")
    def write(request: Request):

        def operation(c, actor):
            c.execute(
                "INSERT INTO effects VALUES (?)",
                (actor["user_id"],),
            )

            return {"ok": True}

        return execute_http_policy(
            request,
            connection,
            route_template="/api/users",
            cookie_name=COOKIE,
            operation=operation,
        )

    @app.get("/api/records")
    def records(request: Request):
        return execute_http_policy(
            request,
            connection,
            route_template="/api/records",
            cookie_name=COOKIE,
            resource_guard=ResourceGuard.SEARCH,
            resource_check=lambda c, actor: (
                actor["role"] != "03"
            ),
            operation=lambda c, actor: {
                "authorized": True,
            },
        )

    try:
        with TestClient(app) as client:
            yield (
                client,
                connection,
                manager,
                identities,
                tokens,
                clock,
            )
    finally:
        manager.clear()
        connection.close()


def cookie_headers(token):
    return {
        "cookie": COOKIE + "=" + token,
    }


@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_real_http_authenticated(environment, role):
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


@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_real_http_admin_write(environment, role):
    client, c, manager, ids, tokens, clock = environment

    response = client.post(
        "/api/users",
        headers=cookie_headers(tokens[role]),
    )

    expected = 200 if role == "01" else 403

    assert response.status_code == expected

    count = c.execute(
        "SELECT COUNT(*) FROM effects"
    ).fetchone()[0]

    assert count == (1 if role == "01" else 0)

    assert not c.in_transaction


@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_real_http_resource_guard(environment, role):
    client, c, manager, ids, tokens, clock = environment

    response = client.get(
        "/api/records",
        headers=cookie_headers(tokens[role]),
    )

    assert response.status_code == (
        403 if role == "03" else 200
    )


@pytest.mark.parametrize("state", [
    "revoked",
    "expired",
    "disabled",
    "deleted",
])
def test_real_http_stale_session(environment, state):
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
        "/api/me",
        headers=cookie_headers(tokens["01"]),
    )

    assert response.status_code == 401

    assert response.json() == {
        "detail": "Authentication required",
    }


def test_real_http_missing_session(environment):
    client, c, manager, ids, tokens, clock = environment

    assert client.get("/api/me").status_code == 401


def test_real_http_query_token(environment):
    client, c, manager, ids, tokens, clock = environment

    response = client.get(
        "/api/me",
        params={"token": tokens["01"]},
    )

    assert response.status_code == 401


def test_real_http_conflicting_credentials(environment):
    client, c, manager, ids, tokens, clock = environment

    response = client.get(
        "/api/me",
        headers={
            "cookie": COOKIE + "=" + tokens["01"],
            "authorization": "Bearer " + tokens["01"],
        },
    )

    assert response.status_code == 401


def test_real_http_role_downgrade(environment):
    client, c, manager, ids, tokens, clock = environment

    c.execute(
        "UPDATE users SET role='02' WHERE user_id=?",
        (ids["01"],),
    )
    c.commit()

    response = client.post(
        "/api/users",
        headers=cookie_headers(tokens["01"]),
    )

    assert response.status_code == 403

    assert c.execute(
        "SELECT COUNT(*) FROM effects"
    ).fetchone()[0] == 0


@pytest.mark.parametrize("route", [
    None,
    "/api/users",
    "/unregistered",
])
def test_route_binding_rejection(environment, route):
    client, c, manager, ids, tokens, clock = environment

    request = make_request(
        [("cookie", COOKIE + "=" + tokens["01"])],
        route=route,
    )

    called = []

    assert_status(
        403,
        lambda: execute_http_policy(
            request,
            c,
            route_template="/api/me",
            cookie_name=COOKIE,
            operation=lambda c, a: called.append(True),
        ),
    )

    assert called == []


def test_unknown_policy_rejected(environment):
    client, c, manager, ids, tokens, clock = environment

    request = make_request(
        route="/unregistered",
    )

    assert_status(
        403,
        lambda: execute_http_policy(
            request,
            c,
            route_template="/unregistered",
            cookie_name=COOKIE,
            operation=lambda c, a: None,
        ),
    )
