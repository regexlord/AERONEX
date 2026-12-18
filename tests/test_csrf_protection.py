
"""Candidate CSRF middleware and HTTP boundary tests."""

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.authentication.csrf_protection import (
    SameOriginProtection,
    validate_trusted_origin,
    is_same_origin_request,
)


ORIGIN = "http://127.0.0.1:8765"


@pytest.fixture
def environment():

    app = FastAPI()
    state = {"mutations": 0}

    @app.api_route(
        "/api/resource",
        methods=[
            "GET",
            "HEAD",
            "OPTIONS",
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
        ],
    )
    def resource():

        return {"ok": True}

    @app.post("/api/mutation")
    def mutation():

        state["mutations"] += 1
        return {"ok": True}

    @app.post("/api/login")
    def login():

        state["mutations"] += 1
        return {"ok": True}

    @app.post("/api/logout")
    def logout():

        state["mutations"] += 1
        return {"ok": True}

    app.add_middleware(
        SameOriginProtection,
        trusted_origin=ORIGIN,
    )

    with TestClient(
        app,
        base_url=ORIGIN,
    ) as client:

        yield client, state


@pytest.mark.parametrize(
    "origin",
    [
        "http://127.0.0.1:8765",
        "http://localhost:8765",
        "https://aeronex.example",
        "https://aeronex.example:8443",
    ],
)
def test_valid_configuration(origin):

    assert validate_trusted_origin(origin) == origin


@pytest.mark.parametrize(
    "origin",
    [
        None,
        True,
        123,
        "",
        "null",
        "*",
        "file://localhost",
        "http://example.com",
        "http://192.168.1.10",
        "https://example.com/",
        "https://example.com/path",
        "https://example.com?x=1",
        "https://example.com#fragment",
        "https://user@example.com",
        "https://example.com:0",
        "https://example.com:65536",
        "https://example.com:443",
        "http://localhost:80",
        "HTTPS://example.com",
        "https://EXAMPLE.COM",
        " https://example.com",
        "https://example.com ",
        "https://example.com\n",
        "https://example.com,https://evil.example",
    ],
)
def test_invalid_configuration(origin):

    with pytest.raises(ValueError):
        validate_trusted_origin(origin)


@pytest.mark.parametrize(
    "method",
    ["GET", "HEAD", "OPTIONS"],
)
def test_safe_methods(environment, method):

    client, state = environment

    response = client.request(
        method,
        "/api/resource",
    )

    assert response.status_code == 200
    assert state["mutations"] == 0


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE"],
)
def test_unsafe_method_same_origin(
    environment,
    method,
):

    client, state = environment

    response = client.request(
        method,
        "/api/resource",
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 200


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE"],
)
@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Origin": "null"},
        {"Origin": "https://evil.example"},
        {"Origin": "http://localhost:8765"},
        {"Origin": "http://127.0.0.1:8766"},
        {"Origin": ORIGIN + "/"},
        {"Origin": ORIGIN + ".evil.example"},
        {"Origin": ORIGIN + ",https://evil.example"},
        {"Origin": ORIGIN, "Sec-Fetch-Site": "cross-site"},
        {"Origin": ORIGIN, "Sec-Fetch-Site": "same-site"},
        {"Origin": ORIGIN, "Sec-Fetch-Site": "none"},
    ],
)
def test_unsafe_method_rejection(
    environment,
    method,
    headers,
):

    client, state = environment

    response = client.request(
        method,
        "/api/resource",
        headers=headers,
    )

    assert response.status_code == 403

    assert response.json() == {
        "detail": "Request origin rejected"
    }

    assert response.headers["cache-control"] == (
        "no-store"
    )

    assert response.headers[
        "x-content-type-options"
    ] == "nosniff"

    assert state["mutations"] == 0


@pytest.mark.parametrize(
    "path",
    [
        "/api/mutation",
        "/api/login",
        "/api/logout",
    ],
)
def test_cross_origin_nonmutation(
    environment,
    path,
):

    client, state = environment

    response = client.post(
        path,
        headers={
            "Origin": "https://evil.example",
            "Cookie": "session=synthetic",
        },
    )

    assert response.status_code == 403
    assert state["mutations"] == 0


@pytest.mark.parametrize(
    "path",
    [
        "/api/mutation",
        "/api/login",
        "/api/logout",
    ],
)
def test_same_origin_dispatch(environment, path):

    client, state = environment

    response = client.post(
        path,
        headers={
            "Origin": ORIGIN,
            "Sec-Fetch-Site": "same-origin",
        },
    )

    assert response.status_code == 200
    assert state["mutations"] == 1


@pytest.mark.parametrize(
    "headers",
    [
        [
            ("Origin", ORIGIN),
            ("Origin", ORIGIN),
        ],
        [
            ("Origin", ORIGIN),
            ("Origin", "https://evil.example"),
        ],
        [
            ("Origin", ORIGIN),
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        [
            ("Origin", ORIGIN),
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Site", "cross-site"),
        ],
    ],
)
def test_duplicate_headers(environment, headers):

    client, state = environment

    response = client.post(
        "/api/mutation",
        headers=headers,
    )

    assert response.status_code == 403
    assert state["mutations"] == 0


@pytest.mark.parametrize(
    "headers",
    [
        {
            "Origin": "https://evil.example",
            "Host": "evil.example",
        },
        {
            "Origin": "https://evil.example",
            "X-Forwarded-Host": "evil.example",
        },
        {
            "Origin": "https://evil.example",
            "Forwarded": "host=evil.example;proto=https",
        },
        {
            "Referer": ORIGIN + "/",
        },
        {
            "Origin": "https://evil.example",
            "Authorization": "Bearer synthetic",
        },
    ],
)
def test_no_untrusted_header_bypass(
    environment,
    headers,
):

    client, state = environment

    response = client.post(
        "/api/mutation",
        headers=headers,
    )

    assert response.status_code == 403
    assert state["mutations"] == 0


@pytest.mark.parametrize(
    "value",
    [
        b"null",
        b"",
        b" " + ORIGIN.encode("ascii"),
        ORIGIN.encode("ascii") + b" ",
        ORIGIN.encode("ascii") + b"\x00",
        b"\xff",
    ],
)
def test_raw_origin_rejection(value):

    scope = {
        "headers": [
            (b"origin", value),
        ],
    }

    assert not is_same_origin_request(
        scope,
        ORIGIN,
    )
