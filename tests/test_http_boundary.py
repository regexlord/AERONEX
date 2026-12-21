
"""HTTP boundary security regression."""

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.responses import JSONResponse
from starlette.websockets import WebSocketDisconnect

from backend.authentication.http_boundary import (
    HttpBoundary,
    trusted_authority,
)


ORIGIN = "http://127.0.0.1:8765"
HOST = "127.0.0.1:8765"


@pytest.fixture
def environment():

    app = FastAPI()

    state = {
        "reads": 0,
        "writes": 0,
    }

    @app.get("/api/resource")
    def read():

        state["reads"] += 1

        return {"ok": True}

    @app.post("/api/resource")
    def write():

        state["writes"] += 1

        return {"ok": True}

    @app.options("/api/resource")
    def options():

        return {"ok": True}

    @app.get("/api/cors")
    def cors():

        return JSONResponse(
            {"ok": True},
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
                "Access-Control-Allow-Methods": "*",
                "Access-Control-Allow-Headers": "*",
                "Access-Control-Expose-Headers": "*",
                "Access-Control-Max-Age": "600",
                "Access-Control-Allow-Private-Network": "true",
                "X-Test-Header": "preserved",
            },
        )

    @app.websocket("/ws")
    async def websocket_endpoint(websocket):

        await websocket.accept()
        await websocket.close()

    wrapped = HttpBoundary(
        app,
        trusted_origin=ORIGIN,
    )

    with TestClient(
        wrapped,
        base_url=ORIGIN,
    ) as client:

        yield client, state


@pytest.mark.parametrize(
    "origin,expected",
    [
        (
            "http://127.0.0.1:8765",
            b"127.0.0.1:8765",
        ),
        (
            "http://localhost:9000",
            b"localhost:9000",
        ),
        (
            "https://aeronex.example",
            b"aeronex.example",
        ),
        (
            "https://aeronex.example:8443",
            b"aeronex.example:8443",
        ),
    ],
)
def test_authority_configuration(origin, expected):

    assert trusted_authority(origin) == expected


@pytest.mark.parametrize(
    "origin",
    [
        None,
        "",
        "*",
        "null",
        "http://evil.example",
        "https://example.com/",
        "https://user@example.com",
        "https://example.com:443",
    ],
)
def test_invalid_configuration(origin):

    with pytest.raises(ValueError):

        trusted_authority(origin)


@pytest.mark.parametrize(
    "method",
    ["GET", "POST"],
)
def test_valid_host(environment, method):

    client, state = environment

    response = client.request(
        method,
        "/api/resource",
        headers={
            "Host": HOST,
            "Origin": ORIGIN,
        },
    )

    assert response.status_code == 200

    if method == "GET":

        assert state == {
            "reads": 1,
            "writes": 0,
        }

    else:

        assert state == {
            "reads": 0,
            "writes": 1,
        }


@pytest.mark.parametrize(
    "method",
    ["GET", "POST"],
)
@pytest.mark.parametrize(
    "host",
    [
        "",
        "evil.example",
        "localhost:8765",
        "127.0.0.1",
        "127.0.0.1:8766",
        "127.0.0.1:08765",
        "127.0.0.1.evil.example:8765",
        "127.0.0.1:8765.evil.example",
        "127.0.0.1:8765,evil.example",
        "127.0.0.1:8765 ",
        " 127.0.0.1:8765",
        "127.0.0.1.:8765",
        "2130706433:8765",
        "0177.0.0.1:8765",
        "[::1]:8765",
    ],
)
def test_invalid_host_nonmutation(
    environment,
    method,
    host,
):

    client, state = environment

    response = client.request(
        method,
        "/api/resource",
        headers={
            "Host": host,
            "Origin": ORIGIN,
        },
    )

    assert response.status_code == 403

    assert response.json() == {
        "detail": "Request boundary rejected",
    }

    assert response.headers["cache-control"] == (
        "no-store"
    )

    assert state == {
        "reads": 0,
        "writes": 0,
    }


@pytest.mark.parametrize(
    "hosts",
    [
        [HOST, HOST],
        [HOST, "evil.example"],
        ["evil.example", HOST],
        ["evil.example", "evil.example"],
    ],
)
def test_duplicate_host(environment, hosts):

    client, state = environment

    response = client.get(
        "/api/resource",
        headers=[
            ("Host", hosts[0]),
            ("Host", hosts[1]),
        ],
    )

    assert response.status_code == 403

    assert state["reads"] == 0


@pytest.mark.parametrize(
    "method",
    ["GET", "POST"],
)
@pytest.mark.parametrize(
    "origin",
    [
        "null",
        "https://evil.example",
        "http://localhost:8765",
        ORIGIN + "/",
        ORIGIN + ",https://evil.example",
    ],
)
def test_cross_origin_nonmutation(
    environment,
    method,
    origin,
):

    client, state = environment

    response = client.request(
        method,
        "/api/resource",
        headers={"Origin": origin},
    )

    assert response.status_code == 403

    assert state == {
        "reads": 0,
        "writes": 0,
    }


@pytest.mark.parametrize(
    "method",
    ["GET", "POST"],
)
def test_duplicate_origin(environment, method):

    client, state = environment

    response = client.request(
        method,
        "/api/resource",
        headers=[
            ("Origin", ORIGIN),
            ("Origin", ORIGIN),
        ],
    )

    assert response.status_code == 403

    assert state == {
        "reads": 0,
        "writes": 0,
    }


@pytest.mark.parametrize(
    "header,value",
    [
        ("X-Forwarded-Host", HOST),
        ("X-Original-Host", HOST),
        ("Forwarded", "host=" + HOST),
        ("X-Forwarded-Proto", "http"),
    ],
)
def test_forwarded_host_bypass(
    environment,
    header,
    value,
):

    client, state = environment

    response = client.post(
        "/api/resource",
        headers={
            "Host": "evil.example",
            "Origin": ORIGIN,
            header: value,
        },
    )

    assert response.status_code == 403

    assert state["writes"] == 0


@pytest.mark.parametrize(
    "header,value",
    [
        (
            "Access-Control-Request-Method",
            "POST",
        ),
        (
            "Access-Control-Request-Headers",
            "authorization",
        ),
        (
            "Access-Control-Request-Private-Network",
            "true",
        ),
    ],
)
@pytest.mark.parametrize(
    "origin",
    [
        ORIGIN,
        "https://evil.example",
    ],
)
def test_cors_preflight_rejection(
    environment,
    header,
    value,
    origin,
):

    client, state = environment

    response = client.options(
        "/api/resource",
        headers={
            "Origin": origin,
            header: value,
        },
    )

    assert response.status_code == 403

    assert state == {
        "reads": 0,
        "writes": 0,
    }


@pytest.mark.parametrize(
    "origin",
    [None, ORIGIN],
)
def test_cors_response_header_removal(
    environment,
    origin,
):

    client, state = environment

    headers = {}

    if origin is not None:

        headers["Origin"] = origin

    response = client.get(
        "/api/cors",
        headers=headers,
    )

    assert response.status_code == 200

    assert not any(
        key.lower().startswith(
            "access-control-"
        )
        for key in response.headers
    )

    assert response.headers[
        "x-test-header"
    ] == "preserved"


def test_missing_origin_read(environment):

    client, state = environment

    response = client.get("/api/resource")

    assert response.status_code == 200
    assert state["reads"] == 1


def test_missing_origin_write(environment):

    client, state = environment

    response = client.post("/api/resource")

    assert response.status_code == 403

    assert response.json() == {
        "detail": "Request origin rejected",
    }

    assert state["writes"] == 0


@pytest.mark.parametrize(
    "fetch_site",
    [
        "cross-site",
        "same-site",
        "none",
    ],
)
def test_csrf_fetch_metadata_preserved(
    environment,
    fetch_site,
):

    client, state = environment

    response = client.post(
        "/api/resource",
        headers={
            "Origin": ORIGIN,
            "Sec-Fetch-Site": fetch_site,
        },
    )

    assert response.status_code == 403
    assert state["writes"] == 0


def test_websocket_disabled(environment):

    client, state = environment

    with pytest.raises(
        WebSocketDisconnect
    ) as error:

        with client.websocket_connect(
            "/ws",
            headers={"Origin": ORIGIN},
        ):

            pytest.fail(
                "Unexpected websocket connection"
            )

    assert error.value.code == 1008


@pytest.mark.parametrize(
    "headers",
    [
        [],
        [(b"host", b"")],
        [(b"host", b"evil.example")],
        [
            (b"host", HOST.encode("ascii")),
            (b"host", HOST.encode("ascii")),
        ],
    ],
)
@pytest.mark.anyio
async def test_raw_host_rejection(
    headers,
    anyio_backend,
):

    if anyio_backend != "asyncio":

        pytest.fail(
            "Unexpected async backend"
        )

    dispatched = []
    messages = []

    async def downstream(scope, receive, send):

        dispatched.append(True)

    async def receive():

        return {
            "type": "http.request",
            "body": b"",
            "more_body": False,
        }

    async def send(message):

        messages.append(message)

    app = HttpBoundary(
        downstream,
        trusted_origin=ORIGIN,
    )

    await app(
        {
            "type": "http",
            "method": "GET",
            "headers": headers,
        },
        receive,
        send,
    )

    assert dispatched == []

    assert messages[0]["type"] == (
        "http.response.start"
    )

    assert messages[0]["status"] == 403


@pytest.fixture
def anyio_backend():

    return "asyncio"
