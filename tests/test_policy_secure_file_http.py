from contextlib import contextmanager
from dataclasses import replace

import pytest

from fastapi import FastAPI, APIRouter, Request
from fastapi.testclient import TestClient
from starlette.responses import Response

from backend.documents import (
    policy_secure_file_http as module,
)

from backend.permissions.api_policy import (
    AccessLevel,
    CredentialMode,
    Operation,
    ResourceGuard,
)


TOKEN = "a" * 64
COOKIE = "aeronex_session"

MODES = ("preview", "download")


@pytest.fixture(params=["direct", "nested"])
def environment(request, monkeypatch, tmp_path):

    calls = []

    @contextmanager
    def connection_context():
        raise AssertionError(
            "Connection must belong to streaming response"
        )
        yield

    class RecordingResponse(Response):

        def __init__(
            self,
            factory,
            token,
            record_id,
            storage_root,
            mode,
        ):

            calls.append({
                "factory": factory,
                "token": token,
                "record_id": record_id,
                "root": storage_root,
                "mode": mode,
            })

            super().__init__(
                content=b"authorized-response-delegation",
                status_code=200,
            )

    monkeypatch.setattr(
        module,
        "AuthorizedFileResponse",
        RecordingResponse,
    )

    router = module.create_policy_secure_file_router(
        connection_context,
        tmp_path,
        cookie_name=COOKIE,
    )

    app = FastAPI()

    if request.param == "nested":

        parent = APIRouter()
        parent.include_router(router)
        app.include_router(parent)

    else:

        app.include_router(router)

    with TestClient(app) as client:
        yield client, calls, connection_context, tmp_path


def path(mode, record_id=2):

    return f"/api/secure-files/{record_id}/{mode}"


def bearer(token=TOKEN):

    return {
        "Authorization": "Bearer " + token
    }


@pytest.mark.parametrize("mode", MODES)
def test_valid_policy_delegation(environment, mode):

    client, calls, factory, root = environment

    response = client.get(
        path(mode),
        headers=bearer(),
    )

    assert response.status_code == 200

    assert calls == [{
        "factory": factory,
        "token": TOKEN,
        "record_id": 2,
        "root": root,
        "mode": mode,
    }]


@pytest.mark.parametrize("mode", MODES)
def test_missing_credentials(environment, mode):

    client, calls, _, _ = environment

    response = client.get(path(mode))

    assert response.status_code == 401
    assert calls == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "authorization",
    [
        "Basic abc",
        "Bearer",
        "Bearer ",
        "Bearer  abc",
        "Bearer abc def",
        "Bearer " + "a" * 513,
    ],
)
def test_invalid_bearer(
    environment,
    mode,
    authorization,
):

    client, calls, _, _ = environment

    response = client.get(
        path(mode),
        headers={
            "Authorization": authorization
        },
    )

    assert response.status_code in (400, 401)
    assert calls == []


@pytest.mark.parametrize("mode", MODES)
def test_duplicate_authorization(environment, mode):

    client, calls, _, _ = environment

    response = client.get(
        path(mode),
        headers=[
            ("Authorization", "Bearer " + TOKEN),
            ("Authorization", "Bearer " + TOKEN),
        ],
    )

    assert response.status_code in (400, 401)
    assert calls == []


@pytest.mark.parametrize("mode", MODES)
def test_cookie_only_rejected(environment, mode):

    client, calls, _, _ = environment

    response = client.get(
        path(mode),
        headers={
            "Cookie": COOKIE + "=" + TOKEN
        },
    )

    assert response.status_code in (400, 401, 403)
    assert calls == []


@pytest.mark.parametrize("mode", MODES)
def test_ambiguous_credentials(environment, mode):

    client, calls, _, _ = environment

    response = client.get(
        path(mode),
        headers={
            **bearer(),
            "Cookie": COOKIE + "=" + TOKEN,
        },
    )

    assert response.status_code in (400, 401, 403)
    assert calls == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "key",
    [
        "token",
        "access_token",
        "session_token",
        "authorization",
        "bearer",
        "api_key",
        "sid",
        COOKIE,
    ],
)
def test_query_credentials_rejected(
    environment,
    mode,
    key,
):

    client, calls, _, _ = environment

    response = client.get(
        path(mode),
        params={key: TOKEN},
        headers=bearer(),
    )

    assert response.status_code in (400, 401, 403)
    assert calls == []
    assert TOKEN not in response.text


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "record_id",
    [0, -1, 2**63],
)
def test_invalid_record_identity(
    environment,
    mode,
    record_id,
):

    client, calls, _, _ = environment

    response = client.get(
        path(mode, record_id),
        headers=bearer(),
    )

    assert response.status_code == 404
    assert calls == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "field,value",
    [
        ("access", AccessLevel.ADMIN),
        ("credentials", CredentialMode.COOKIE),
        ("operation", Operation.WRITE),
        ("resource_guard", ResourceGuard.SEARCH),
    ],
)
def test_policy_mismatch_rejected(
    environment,
    monkeypatch,
    mode,
    field,
    value,
):

    client, calls, _, _ = environment

    original = module.get_api_policy

    def changed_policy(method, template):

        policy = original(method, template)

        return replace(
            policy,
            **{field: value},
        )

    monkeypatch.setattr(
        module,
        "get_api_policy",
        changed_policy,
    )

    response = client.get(
        path(mode),
        headers=bearer(),
    )

    assert response.status_code in (403, 500)
    assert calls == []


@pytest.mark.parametrize("mode", MODES)
def test_internal_failure_redaction(
    environment,
    monkeypatch,
    mode,
):

    client, calls, _, _ = environment

    def fail(*args, **kwargs):
        raise RuntimeError(
            "private-path-secret-database-information"
        )

    monkeypatch.setattr(
        module,
        "require_effective_route_binding",
        fail,
    )

    response = client.get(
        path(mode),
        headers=bearer(),
    )

    assert response.status_code == 500
    assert "private-path" not in response.text
    assert calls == []

    assert "no-store" in (
        response.headers["cache-control"]
    )


@pytest.mark.parametrize("mode", MODES)
def test_error_response_headers(environment, mode):

    client, calls, _, _ = environment

    response = client.get(path(mode))

    assert response.status_code == 401

    assert "no-store" in (
        response.headers["cache-control"]
    )

    assert response.headers[
        "x-content-type-options"
    ] == "nosniff"

    assert response.headers[
        "referrer-policy"
    ] == "no-referrer"

    assert response.headers[
        "www-authenticate"
    ] == "Bearer"

    assert calls == []


@pytest.mark.parametrize("mode", MODES)
def test_route_alias_rejected(
    environment,
    mode,
):

    _, calls, factory, root = environment

    app = FastAPI()

    @app.get("/unregistered/{record_id}")
    async def alias(
        record_id: int,
        request: Request,
    ):

        return module.create_policy_file_response(
            request,
            record_id,
            connection_context=factory,
            storage_root=root,
            cookie_name=COOKIE,
            mode=mode,
        )

    with TestClient(app) as client:

        response = client.get(
            "/unregistered/2",
            headers=bearer(),
        )

    assert response.status_code == 403
    assert calls == []


@pytest.mark.parametrize("mode", MODES)
def test_wrong_http_method(environment, mode):

    client, calls, _, _ = environment

    response = client.post(
        path(mode),
        headers=bearer(),
    )

    assert response.status_code == 405
    assert calls == []


def test_invalid_connection_factory():

    with pytest.raises(TypeError):

        module.create_policy_secure_file_router(
            None,
            None,
            cookie_name=COOKIE,
        )


# R2: Additional canonical identity regression.


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "raw_id",
    ["002", "+2"],
)
def test_noncanonical_identity_rejected(
    environment,
    mode,
    raw_id,
):

    client, calls, _, _ = environment

    response = client.get(
        path(mode, raw_id),
        headers=bearer(),
    )

    assert response.status_code == 403
    assert calls == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "record_id",
    [1, 2**63 - 1],
)
def test_canonical_identity_boundaries(
    environment,
    mode,
    record_id,
):

    client, calls, factory, root = environment

    response = client.get(
        path(mode, record_id),
        headers=bearer(),
    )

    assert response.status_code == 200

    assert calls == [{
        "factory": factory,
        "token": TOKEN,
        "record_id": record_id,
        "root": root,
        "mode": mode,
    }]
