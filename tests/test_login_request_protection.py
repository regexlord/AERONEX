import asyncio
import json

import pytest

from backend.authentication.request_protection import (
    LoginRequestProtection,
    MAX_LOGIN_BODY_BYTES
)

from backend.authentication import auth as auth_module


pytestmark = pytest.mark.security


def request_message(body=b"", more=False):

    return {
        "type": "http.request",
        "body": body,
        "more_body": more
    }


def simulate(
    messages,
    headers=None,
    path="/api/login",
    method="POST",
    scope_type="http",
    limit=MAX_LOGIN_BODY_BYTES
):

    received = []
    sent = []
    calls = []
    reads = []

    pending = iter(messages)

    async def receive():

        reads.append(True)

        return next(
            pending,
            {"type": "http.disconnect"}
        )

    async def send(message):

        sent.append(message)

    async def downstream(scope, receive, send):

        calls.append(scope)

        if scope["type"] != "http":
            return

        while True:

            message = await receive()

            if message["type"] == "http.disconnect":
                return

            received.append(
                message.get("body", b"")
            )

            if not message.get("more_body", False):
                break

        await send({
            "type": "http.response.start",
            "status": 200,
            "headers": []
        })

        await send({
            "type": "http.response.body",
            "body": b"ok"
        })

    scope = {
        "type": scope_type,
        "method": method,
        "path": path,
        "headers": headers or [],
        "asgi": {"version": "3.0"}
    }

    middleware = LoginRequestProtection(
        downstream,
        max_body_bytes=limit
    )

    asyncio.run(
        middleware(scope, receive, send)
    )

    status = next(
        (
            message["status"]
            for message in sent
            if message["type"] == "http.response.start"
        ),
        None
    )

    return {
        "status": status,
        "body": b"".join(received),
        "calls": calls,
        "reads": len(reads),
        "sent": sent
    }


def assert_rejected(result, status):

    assert result["status"] == status
    assert result["calls"] == []

    start = next(
        message
        for message in result["sent"]
        if message["type"] == "http.response.start"
    )

    assert dict(start["headers"])[
        b"cache-control"
    ] == b"no-store"


def test_default_body_limit():

    assert MAX_LOGIN_BODY_BYTES == 16384


@pytest.mark.parametrize(
    "value",
    [0, -1, True, False, 1.5, None, "16384"]
)
def test_invalid_limit_configuration(value):

    with pytest.raises(ValueError):

        LoginRequestProtection(
            None,
            max_body_bytes=value
        )


@pytest.mark.parametrize(
    "size",
    [0, 1, 1024, 16383, 16384]
)
@pytest.mark.parametrize(
    "declared",
    [True, False]
)
def test_valid_body_boundaries(size, declared):

    body = b"x" * size

    headers = (
        [(b"content-length", str(size).encode())]
        if declared else []
    )

    result = simulate(
        [request_message(body)],
        headers=headers
    )

    assert result["status"] == 200
    assert result["body"] == body
    assert len(result["calls"]) == 1


@pytest.mark.parametrize(
    "size",
    [16385, 32768, 65536]
)
def test_declared_oversized_body(size):

    result = simulate(
        [request_message(b"x")],
        headers=[
            (
                b"content-length",
                str(size).encode()
            )
        ]
    )

    assert_rejected(result, 413)

    assert result["reads"] == 0


@pytest.mark.parametrize(
    "size",
    [16385, 32768, 65536]
)
def test_actual_oversized_body(size):

    result = simulate(
        [request_message(b"x" * size)]
    )

    assert_rejected(result, 413)


@pytest.mark.parametrize(
    "value",
    [
        b"",
        b"-1",
        b"+1",
        b"1.5",
        b"abc",
        b" 10",
        b"10 ",
        b"1,1",
        b"9" * 21
    ]
)
def test_invalid_content_length(value):

    result = simulate(
        [request_message(b"x")],
        headers=[
            (b"content-length", value)
        ]
    )

    assert_rejected(result, 400)

    assert result["reads"] == 0


@pytest.mark.parametrize(
    "values",
    [(b"1", b"1"), (b"1", b"2")]
)
def test_duplicate_content_length(values):

    result = simulate(
        [request_message(b"x")],
        headers=[
            (b"content-length", values[0]),
            (b"Content-Length", values[1])
        ]
    )

    assert_rejected(result, 400)

    assert result["reads"] == 0


@pytest.mark.parametrize(
    "declared, actual",
    [(0, 1), (1, 0), (10, 9), (9, 10)]
)
def test_content_length_mismatch(declared, actual):

    result = simulate(
        [request_message(b"x" * actual)],
        headers=[
            (
                b"content-length",
                str(declared).encode()
            )
        ]
    )

    assert_rejected(result, 400)


@pytest.mark.parametrize(
    "chunks",
    [
        [b"a", b"b", b"c"],
        [b"", b"abc", b""],
        [b"x" * 8192, b"y" * 8192]
    ]
)
def test_chunked_body_reconstruction(chunks):

    messages = [
        request_message(
            chunk,
            index < len(chunks) - 1
        )
        for index, chunk in enumerate(chunks)
    ]

    result = simulate(messages)

    assert result["status"] == 200
    assert result["body"] == b"".join(chunks)


def test_chunked_body_exceeds_limit():

    result = simulate([
        request_message(b"x" * 8192, True),
        request_message(b"y" * 8192, True),
        request_message(b"z", False)
    ])

    assert_rejected(result, 413)


def test_oversized_actual_body_with_small_declaration():

    result = simulate(
        [request_message(b"x" * 16385)],
        headers=[(b"content-length", b"1")]
    )

    assert_rejected(result, 413)


@pytest.mark.parametrize(
    "messages",
    [
        [{"type": "http.disconnect"}],
        [
            request_message(b"abc", True),
            {"type": "http.disconnect"}
        ]
    ]
)
def test_client_disconnect(messages):

    result = simulate(messages)

    assert result["calls"] == []
    assert result["sent"] == []


def test_invalid_asgi_message():

    result = simulate([
        {"type": "unexpected.message"}
    ])

    assert_rejected(result, 400)


@pytest.mark.parametrize(
    "path, method",
    [
        ("/api/upload", "POST"),
        ("/api/records", "POST"),
        ("/api/login", "GET"),
        ("/api/login", "OPTIONS"),
        ("/api/logout", "POST"),
        ("/", "POST")
    ]
)
def test_non_login_passthrough(path, method):

    body = b"x" * 32768

    result = simulate(
        [request_message(body)],
        path=path,
        method=method
    )

    assert result["status"] == 200
    assert result["body"] == body


@pytest.mark.parametrize(
    "scope_type",
    ["lifespan", "websocket"]
)
def test_non_http_passthrough(scope_type):

    result = simulate(
        [],
        scope_type=scope_type
    )

    assert len(result["calls"]) == 1
    assert result["reads"] == 0


@pytest.mark.parametrize(
    "path",
    ["/api/login", "/api/login/"]
)
def test_login_path_variants(path):

    result = simulate(
        [request_message(b"x" * 16385)],
        path=path
    )

    assert_rejected(result, 413)


@pytest.mark.parametrize(
    "size",
    [16385, 32768, 65536]
)
def test_api_oversized_body_never_authenticates(
    api_client, monkeypatch, size
):

    calls = []

    def forbidden(*args, **kwargs):

        calls.append(True)

        raise AssertionError(
            "Authentication must not be reached"
        )

    monkeypatch.setattr(
        auth_module,
        "_login_verified",
        forbidden
    )

    response = api_client["client"].post(
        "/api/login",
        content=b"x" * size,
        headers={
            "Content-Type": "application/json"
        }
    )

    assert response.status_code == 413
    assert calls == []

    assert response.headers["Cache-Control"] == "no-store"

    assert api_client["client"].get(
        "/api/me"
    ).status_code == 401


@pytest.mark.parametrize(
    "size",
    [16383, 16384, 16385]
)
def test_api_exact_body_boundary(
    api_client, size
):

    body = json.dumps({
        "name": "testadmin",
        "password": api_client["password"]
    }).encode("utf-8")

    body += b" " * (size - len(body))

    assert len(body) == size

    response = api_client["client"].post(
        "/api/login",
        content=body,
        headers={
            "Content-Type": "application/json"
        }
    )

    expected = 200 if size <= 16384 else 413

    assert response.status_code == expected


def test_api_normal_login_and_logout(api_client):

    client = api_client["client"]

    response = client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": api_client["password"]
        }
    )

    assert response.status_code == 200

    assert client.get(
        "/api/me"
    ).status_code == 200

    assert client.post(
        "/api/logout"
    ).status_code == 200

    assert client.get(
        "/api/me"
    ).status_code == 401


def test_api_malformed_json(api_client):

    response = api_client["client"].post(
        "/api/login",
        content=b'{"name":',
        headers={
            "Content-Type": "application/json"
        }
    )

    assert response.status_code == 422


def test_api_valid_request_after_oversized_body(
    api_client
):

    client = api_client["client"]

    response = client.post(
        "/api/login",
        content=b"x" * 20000
    )

    assert response.status_code == 413

    response = client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": api_client["password"]
        }
    )

    assert response.status_code == 200


def test_api_oversized_body_does_not_consume_login_attempt(
    api_client
):

    client = api_client["client"]

    before = auth_module.login_rate_limiter.snapshot()

    response = client.post(
        "/api/login",
        content=b"x" * 20000
    )

    assert response.status_code == 413

    assert (
        auth_module.login_rate_limiter.snapshot()
        == before
    )


def test_api_document_upload_unaffected(api_client):

    client = api_client["client"]

    assert client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": api_client["password"]
        }
    ).status_code == 200

    assert client.post(
        "/api/records",
        json={
            "code": "REQUESTTEST",
            "title": "Request protection test",
            "kind": "topic",
            "platform": "",
            "part": "",
            "restricted": 0
        }
    ).status_code == 200

    response = client.post(
        "/api/upload",
        data={
            "code": "REQUESTTEST",
            "title": "Large test document",
            "kind": "document",
            "platform": "",
            "part": "",
            "restricted": "0"
        },
        files={
            "file": (
                "request-test.txt",
                b"x" * 32768,
                "text/plain"
            )
        }
    )

    assert response.status_code == 200
