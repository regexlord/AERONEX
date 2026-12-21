import asyncio
import json

from datetime import (
    datetime,
    timedelta,
    timezone,
)

import pytest

from fastapi import (
    FastAPI,
    APIRouter,
    Request,
    HTTPException,
)

from fastapi.testclient import TestClient

from starlette.datastructures import Headers

from backend.permissions import (
    http_permission_payload as module,
)

from backend.permissions.model import (
    PermissionOrigin,
)

from backend.permissions.permission_metadata import (
    PermissionMetadata,
    PermissionStatus,
    permission_status,
    permission_is_effective,
)


COOKIE = "aeronex_session"
TOKEN = "a" * 64

SUBJECT = "12345678-1234-4234-8234-123456789abc"

ORIGINS = tuple(
    item.value for item in PermissionOrigin
)

AUTH = {
    "Cookie": COOKIE + "=" + TOKEN,
}


def grant_data():

    return {
        "subject_id": SUBJECT,
        "scope": "record",
        "target": "2",
        "effect": "ALLOW",
        "origin": ORIGINS[0],
        "reason": "Engineering access",
    }


def revoke_data():

    return {
        "origin": ORIGINS[0],
        "reason": "Access no longer required",
    }


@pytest.fixture(params=["direct", "nested"])
def environment(request, monkeypatch):

    calls = []
    connection = object()

    def grant(req, c, **kwargs):

        assert c is connection

        calls.append(("grant", kwargs))

        return {"accepted": True}

    def revoke(req, c, **kwargs):

        assert c is connection

        calls.append(("revoke", kwargs))

        return {"accepted": True}

    monkeypatch.setattr(
        module,
        "grant_http_permission",
        grant,
    )

    monkeypatch.setattr(
        module,
        "revoke_http_permission",
        revoke,
    )

    router = APIRouter(
        prefix="/api/permissions"
    )

    @router.post("/grant")
    async def grant_endpoint(req: Request):

        return await module.grant_permission_json(
            req,
            connection,
            cookie_name=COOKIE,
        )

    @router.delete("/{permission_id}")
    async def revoke_endpoint(
        req: Request,
        permission_id: int,
    ):

        return await module.revoke_permission_json(
            req,
            connection,
            cookie_name=COOKIE,
            permission_id=permission_id,
        )

    app = FastAPI()

    if request.param == "nested":

        parent = APIRouter()
        parent.include_router(router)
        app.include_router(parent)

    else:

        app.include_router(router)

    with TestClient(app) as client:

        yield client, calls


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
def test_valid_grant(
    environment,
    origin,
    effect,
):

    client, calls = environment

    payload = grant_data()

    payload.update({
        "origin": origin,
        "effect": effect,
        "expires_at": "2035-01-02T03:04:05Z",
    })

    response = client.post(
        "/api/permissions/grant",
        headers=AUTH,
        json=payload,
    )

    assert response.status_code == 200

    assert len(calls) == 1

    operation, arguments = calls[0]

    assert operation == "grant"
    assert arguments["origin"] == origin
    assert arguments["effect"] == effect
    assert arguments["subject_id"] == SUBJECT
    assert arguments["cookie_name"] == COOKIE

    assert arguments["expires_at"] == datetime(
        2035, 1, 2, 3, 4, 5,
        tzinfo=timezone.utc,
    )

    assert "actor_id" not in arguments


@pytest.mark.parametrize("origin", ORIGINS)
def test_valid_revoke(
    environment,
    origin,
):

    client, calls = environment

    payload = revoke_data()
    payload["origin"] = origin

    response = client.request(
        "DELETE",
        "/api/permissions/2",
        headers=AUTH,
        json=payload,
    )

    assert response.status_code == 200

    assert calls == [
        (
            "revoke",
            {
                "cookie_name": COOKIE,
                "permission_id": 2,
                **payload,
            },
        )
    ]


@pytest.mark.parametrize(
    "content_type",
    [
        "text/plain",
        "application/xml",
        "application/json; charset=latin-1",
        "application/json; unknown=value",
        "application/x-www-form-urlencoded",
        "multipart/form-data",
    ],
)
def test_unsupported_content_type(
    environment,
    content_type,
):

    client, calls = environment

    response = client.post(
        "/api/permissions/grant",
        headers={
            **AUTH,
            "Content-Type": content_type,
        },
        content=json.dumps(grant_data()),
    )

    assert response.status_code == 415
    assert calls == []


@pytest.mark.parametrize(
    "content_type",
    [
        "application/json",
        "application/json; charset=utf-8",
        "Application/JSON",
    ],
)
def test_supported_content_type(
    environment,
    content_type,
):

    client, calls = environment

    response = client.post(
        "/api/permissions/grant",
        headers={
            **AUTH,
            "Content-Type": content_type,
        },
        content=json.dumps(grant_data()),
    )

    assert response.status_code == 200
    assert len(calls) == 1


def test_missing_content_type(environment):

    client, calls = environment

    response = client.post(
        "/api/permissions/grant",
        headers=AUTH,
        content=b"{}",
    )

    assert response.status_code == 415
    assert calls == []


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"{}",
        b"null",
        b"[]",
        b'{"reason":"x","reason":"y"}',
        b'{"reason":NaN}',
        b'{"reason":"\xff"}',
        b'{"actor_id":"untrusted"}',
        b"{}{}",
    ],
)
def test_invalid_json(
    environment,
    raw,
):

    client, calls = environment

    response = client.post(
        "/api/permissions/grant",
        headers={
            **AUTH,
            "Content-Type": "application/json",
        },
        content=raw,
    )

    assert response.status_code == 400
    assert calls == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("actor_id", SUBJECT),
        ("granted_by", SUBJECT),
        ("created_at", "2035-01-01T00:00:00Z"),
        ("effect", "allow"),
        ("target", 2),
        ("reason", ""),
        ("expires_at", "2035-01-01"),
        ("expires_at", "2035-01-01T00:00:00+03:00"),
    ],
)
def test_invalid_grant_fields(
    environment,
    field,
    value,
):

    client, calls = environment

    payload = grant_data()
    payload[field] = value

    response = client.post(
        "/api/permissions/grant",
        headers=AUTH,
        json=payload,
    )

    assert response.status_code == 400
    assert calls == []


@pytest.mark.parametrize(
    "permission_id",
    [
        "002",
        "+2",
        "0",
        "-1",
        str(2**63),
    ],
)
def test_invalid_permission_identity(
    environment,
    permission_id,
):

    client, calls = environment

    response = client.request(
        "DELETE",
        f"/api/permissions/{permission_id}",
        headers=AUTH,
        json=revoke_data(),
    )

    assert response.status_code == 400
    assert calls == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("permission_id", 7),
        ("revoked_by", SUBJECT),
        ("origin", "unknown"),
        ("reason", ""),
    ],
)
def test_invalid_revocation_fields(
    environment,
    field,
    value,
):

    client, calls = environment

    payload = revoke_data()
    payload[field] = value

    response = client.request(
        "DELETE",
        "/api/permissions/2",
        headers=AUTH,
        json=payload,
    )

    assert response.status_code == 400
    assert calls == []


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer " + TOKEN},
        {
            **AUTH,
            "Authorization": "Bearer " + TOKEN,
        },
    ],
)
def test_invalid_credentials(
    environment,
    headers,
):

    client, calls = environment

    response = client.post(
        "/api/permissions/grant",
        headers=headers,
        json=grant_data(),
    )

    assert response.status_code == 401
    assert calls == []


def test_query_credentials(environment):

    client, calls = environment

    response = client.post(
        "/api/permissions/grant",
        headers=AUTH,
        params={"token": TOKEN},
        json=grant_data(),
    )

    assert response.status_code == 401
    assert calls == []
    assert TOKEN not in response.text


def test_oversized_payload(environment):

    client, calls = environment

    response = client.post(
        "/api/permissions/grant",
        headers={
            **AUTH,
            "Content-Type": "application/json",
        },
        content=b" " * (
            module.MAX_PAYLOAD_BYTES + 1
        ),
    )

    assert response.status_code == 413
    assert calls == []


def test_unsupported_encoding(environment):

    client, calls = environment

    response = client.post(
        "/api/permissions/grant",
        headers={
            **AUTH,
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
        },
        content=b"{}",
    )

    assert response.status_code == 415
    assert calls == []


def test_wrong_method(environment):

    client, calls = environment

    response = client.put(
        "/api/permissions/grant",
        headers=AUTH,
        json=grant_data(),
    )

    assert response.status_code == 405
    assert calls == []


class SyntheticRequest:

    def __init__(self, headers, chunks):

        self.headers = Headers(
            raw=[
                (
                    key.lower().encode("ascii"),
                    value.encode("ascii"),
                )
                for key, value in headers
            ]
        )

        self.chunks = chunks
        self.read_count = 0

    async def stream(self):

        for chunk in self.chunks:

            self.read_count += 1

            yield chunk


def read_request(headers, chunks):

    request = SyntheticRequest(
        [
            ("content-type", "application/json"),
            *headers,
        ],
        chunks,
    )

    return asyncio.run(
        module.read_bounded_json(request)
    )


@pytest.mark.parametrize(
    "chunks",
    [
        [b"{}"],
        [b"{", b"}"],
        [b"", b"{", b"", b"}", b""],
    ],
)
def test_valid_stream_chunks(chunks):

    assert read_request([], chunks) == b"{}"


def test_stream_exact_limit():

    data = b"{}" + b" " * (
        module.MAX_PAYLOAD_BYTES - 2
    )

    assert read_request(
        [],
        [data[:100], data[100:]],
    ) == data


def test_stream_overflow():

    request = SyntheticRequest(
        [("content-type", "application/json")],
        [
            b" " * module.MAX_PAYLOAD_BYTES,
            b"x",
            b"unread",
        ],
    )

    with pytest.raises(HTTPException) as error:

        asyncio.run(
            module.read_bounded_json(request)
        )

    assert error.value.status_code == 413

    assert request.read_count == 2


@pytest.mark.parametrize(
    "headers,status",
    [
        ([("content-length", "-1")], 400),
        ([("content-length", "+2")], 400),
        ([("content-length", "02")], 400),
        ([("content-length", "abc")], 400),
        ([("content-length", "1,2")], 400),
        ([("content-length", "1")], 400),
        ([("content-length", "3")], 400),
        ([("content-length", "16385")], 413),
        ([("content-length", "999999999999999")], 413),
        (
            [
                ("content-length", "2"),
                ("content-length", "2"),
            ],
            400,
        ),
        (
            [("content-type", "application/json")],
            415,
        ),
    ],
)
def test_invalid_stream_headers(
    headers,
    status,
):

    with pytest.raises(HTTPException) as error:

        read_request(headers, [b"{}"])

    assert error.value.status_code == status


def test_valid_content_length():

    assert read_request(
        [("content-length", "2")],
        [b"{", b"}"],
    ) == b"{}"


def test_empty_stream():

    with pytest.raises(HTTPException) as error:

        read_request([], [b""])

    assert error.value.status_code == 400


CREATED = datetime(
    2035, 1, 1,
    tzinfo=timezone.utc,
)

EXPIRES = CREATED + timedelta(days=1)

MICROSECOND = timedelta(microseconds=1)


@pytest.mark.parametrize(
    "now,expected_status,effective",
    [
        (
            CREATED - MICROSECOND,
            PermissionStatus.PENDING,
            False,
        ),
        (
            CREATED,
            PermissionStatus.ACTIVE,
            True,
        ),
        (
            CREATED + MICROSECOND,
            PermissionStatus.ACTIVE,
            True,
        ),
        (
            EXPIRES - MICROSECOND,
            PermissionStatus.ACTIVE,
            True,
        ),
        (
            EXPIRES,
            PermissionStatus.EXPIRED,
            False,
        ),
        (
            EXPIRES + MICROSECOND,
            PermissionStatus.EXPIRED,
            False,
        ),
    ],
)
def test_exact_permission_time_boundary(
    now,
    expected_status,
    effective,
):

    metadata = PermissionMetadata(
        granted_by=SUBJECT,
        reason="Engineering access",
        description="",
        created_at=CREATED,
        expires_at=EXPIRES,
    )

    assert permission_status(
        metadata,
        now=now,
    ) is expected_status

    assert permission_is_effective(
        metadata,
        now=now,
    ) is effective


def test_permanent_permission():

    metadata = PermissionMetadata(
        granted_by=SUBJECT,
        reason="Permanent access",
        description="",
        created_at=CREATED,
        expires_at=None,
    )

    assert permission_is_effective(
        metadata,
        now=CREATED + timedelta(days=3650),
    ) is True
