
import pytest

from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from backend.database.provider import sqlite3

from backend.authentication import auth as auth_module
from backend.authentication import users as users_module

from backend.authentication.database_errors import (
    AuthenticationDatabaseRoute
)

pytestmark = pytest.mark.security


@pytest.mark.parametrize(
    "message",
    [
        "database is locked",
        "database is busy",
        "database table is locked",
        "database table is locked: users",
        "database schema is locked",
        "database schema is locked: main"
    ]
)
def test_contention_response(message):

    app = FastAPI()

    router = APIRouter(
        route_class=AuthenticationDatabaseRoute
    )

    calls = []

    @router.get("/probe")
    def probe():

        calls.append(True)

        raise sqlite3.OperationalError(message)

    app.include_router(router)

    with TestClient(app) as client:

        response = client.get("/probe")

    assert response.status_code == 503

    assert response.json() == {
        "detail": "Service temporarily unavailable"
    }

    assert response.headers["Retry-After"] == "1"
    assert response.headers["Cache-Control"] == "no-store"

    assert message not in response.text

    assert calls == [True]


@pytest.mark.parametrize(
    "error_type,message",
    [
        (
            sqlite3.OperationalError,
            "attempt to write a readonly database"
        ),
        (
            sqlite3.OperationalError,
            "interrupted"
        ),
        (
            sqlite3.OperationalError,
            "no such table: private_table"
        ),
        (
            sqlite3.IntegrityError,
            "UNIQUE constraint failed: users.name"
        )
    ]
)
def test_non_contention_not_mapped(
    error_type, message
):

    app = FastAPI()

    router = APIRouter(
        route_class=AuthenticationDatabaseRoute
    )

    @router.get("/probe")
    def probe():

        raise error_type(message)

    app.include_router(router)

    with TestClient(
        app,
        raise_server_exceptions=False
    ) as client:

        response = client.get("/probe")

    assert response.status_code == 500
    assert "Retry-After" not in response.headers
    assert message not in response.text


@pytest.mark.parametrize(
    "code",
    [5, 6, 261, 262, 517, 773]
)
def test_extended_sqlite_contention_codes(code):

    app = FastAPI()

    router = APIRouter(
        route_class=AuthenticationDatabaseRoute
    )

    @router.get("/probe")
    def probe():

        error = sqlite3.OperationalError(
            "private database diagnostic"
        )

        error.sqlite_errorcode = code

        raise error

    app.include_router(router)

    with TestClient(app) as client:

        response = client.get("/probe")

    assert response.status_code == 503
    assert "private database diagnostic" not in response.text


@pytest.mark.parametrize(
    "module",
    [auth_module, users_module]
)
def test_authentication_routes_use_database_boundary(
    module
):

    routes = module.router.routes

    assert routes

    assert all(
        isinstance(route, AuthenticationDatabaseRoute)
        for route in routes
    )


@pytest.mark.parametrize(
    "path,method,payload",
    [
        (
            "/api/login",
            "POST",
            {
                "name": "testadmin",
                "password": "SyntheticPassword123!"
            }
        ),
        (
            "/api/me",
            "GET",
            None
        ),
        (
            "/api/users",
            "GET",
            None
        )
    ]
)
def test_api_database_contention(
    api_client, monkeypatch, path, method, payload
):

    client = api_client["client"]

    response = client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": api_client["password"]
        }
    )

    assert response.status_code == 200

    def unavailable(*args, **kwargs):

        raise sqlite3.OperationalError(
            "database is locked"
        )

    monkeypatch.setattr(
        auth_module, "db", unavailable
    )

    monkeypatch.setattr(
        users_module, "db", unavailable
    )

    arguments = {}

    if payload is not None:
        arguments["json"] = payload

    response = client.request(
        method,
        path,
        **arguments
    )

    assert response.status_code == 503

    assert response.headers["Retry-After"] == "1"

    assert response.json()["detail"] == (
        "Service temporarily unavailable"
    )
