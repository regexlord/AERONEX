import asyncio

from contextlib import contextmanager

import anyio
import httpx
import pytest

from fastapi import FastAPI

from test_session_file_integration import (
    file_case,
    grant,
    revoke,
    target_for,
    NAME,
    PAYLOAD,
)

from test_session_bound_permissions import session_case
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace

from test_migration_v5_schema import v4

from test_batch_authorization_v9 import (
    DEPARTMENT,
    stamp,
)

from backend.database.unified_migration_v5 import (
    migrate_unified_v5,
    schema_state,
)

from backend.database.transactions import write_transaction

from backend.permissions.model import (
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
)

from backend.documents import secure_file_http as http
from backend.documents import authorized_http_delivery as delivery


PDF = b"%PDF-1.7\nSynthetic integration payload\n%%EOF"
LARGE_PDF = b"%PDF-1.7\n" + b"x" * 200000


@pytest.fixture(params=(0, 1))
def candidate(request):

    fixture = v4.__wrapped__(
        SimpleNamespace(param=request.param)
    )

    c = next(fixture)

    try:
        c.execute("DELETE FROM main.user_permissions")

        admin = c.execute(
            "SELECT user_id FROM main.users "
            "WHERE role='01' LIMIT 1"
        ).fetchone()[0]

        limited = c.execute(
            "SELECT user_id FROM main.users "
            "WHERE role='03' LIMIT 1"
        ).fetchone()[0]

        c.execute(
            "INSERT INTO main.users(name,role,salt,digest) "
            "SELECT 'v8_viewer','02',salt,digest "
            "FROM main.users WHERE user_id=?",
            (admin,),
        )

        viewer = c.execute(
            "SELECT user_id FROM main.users "
            "WHERE name='v8_viewer'"
        ).fetchone()[0]

        records = (
            (3, "ROOT-01", "topic"),
            (4, "ROOT-01", "document"),
            (5, "ROOT-02", "topic"),
            (6, "ROOT-02", "document"),
            (7, "ROOT-01-01", "topic"),
            (8, "ROOT-01-01", "image"),
            (9, "ROOT-010", "topic"),
            (10, "ROOT-010", "document"),
        )

        c.executemany(
            """
            INSERT INTO main.records
            (id,code,title,kind,platform,part,
             restricted,filename,stored)
            VALUES (?,?,?,?,?,?,?,?,?)
            """,
            (
                (
                    rid, code, f"Record {rid}", kind,
                    "", "", 0, None, None,
                )
                for rid, code, kind in records
            ),
        )

        now = datetime.now(timezone.utc)
        created = now - timedelta(days=2)

        assert c.in_transaction

        migrate_unified_v5(c)

        assert schema_state(c) == "UNIFIED_V5"
        assert c.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0] == 5

        c.execute(
            """
            INSERT INTO main.departments
            (department_id,name,name_key,description,
             is_active,created_by,created_at,updated_at)
            VALUES (?,?,?,?,?,?,?,?)
            """,
            (
                DEPARTMENT,
                "V8 Test",
                "v8 test",
                "",
                1,
                admin,
                stamp(created),
                stamp(created),
            ),
        )

        c.execute(
            "UPDATE main.users "
            "SET department_id=? WHERE user_id=?",
            (DEPARTMENT, limited),
        )

        yield c, admin, viewer, limited, now

    finally:
        fixture.close()



@pytest.fixture
def http_case(file_case, monkeypatch):
    c = file_case["c"]
    path = file_case["root"] / NAME

    path.write_bytes(PDF)

    handles = []
    contexts = []

    original = delivery.open_windows_storage_file

    @contextmanager
    def tracked_open(root, stored_name):
        with original(root, stored_name) as stream:
            handles.append(stream)
            yield stream

    monkeypatch.setattr(
        delivery,
        "open_windows_storage_file",
        tracked_open,
    )

    @contextmanager
    def connection_context():
        contexts.append("enter")
        try:
            assert not c.in_transaction
            yield c
        finally:
            assert not c.in_transaction
            contexts.append("exit")

    app = FastAPI()

    app.include_router(
        http.create_secure_file_router(
            connection_context,
            file_case["root"],
        )
    )

    return {
        **file_case,
        "app": app,
        "path": path,
        "handles": handles,
        "contexts": contexts,
        "connection_context": connection_context,
    }


def endpoint(case, mode="preview", record_id=None):
    if record_id is None:
        record_id = case["record_id"]

    return f"/api/secure-files/{record_id}/{mode}"


def request(
    case,
    role="admin",
    *,
    mode="preview",
    record_id=None,
    headers=None,
    query="",
):
    if headers is None:
        headers = {
            "Authorization":
                "Bearer " + case["tokens"][role],
        }

    async def execute():
        transport = httpx.ASGITransport(
            app=case["app"],
            raise_app_exceptions=True,
        )

        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://aeronex.test",
        ) as client:

            return await client.get(
                endpoint(case, mode, record_id) + query,
                headers=headers,
            )

    response = asyncio.run(execute())

    assert not case["c"].in_transaction

    assert all(
        stream.closed
        for stream in case["handles"]
    )

    assert case["contexts"].count(
        "enter"
    ) == case["contexts"].count("exit")

    return response


def assert_protected_error(response, status):
    assert response.status_code == status

    assert "no-store" in response.headers[
        "cache-control"
    ]

    assert response.headers[
        "x-content-type-options"
    ] == "nosniff"

    assert PDF not in response.content
    assert NAME not in response.text

    assert "content-disposition" not in response.headers


@pytest.mark.parametrize("role", ["admin", "viewer"])
@pytest.mark.parametrize("mode", ["preview", "download"])
def test_real_http_privileged_access(http_case, role, mode):
    response = request(http_case, role, mode=mode)

    assert response.status_code == 200
    assert response.content == PDF
    assert response.headers["content-type"] == "application/pdf"
    assert response.headers["content-length"] == str(len(PDF))

    expected = (
        "inline" if mode == "preview" else "attachment"
    )

    assert response.headers[
        "content-disposition"
    ].startswith(expected + ";")

    assert "no-store" in response.headers["cache-control"]
    assert response.headers["accept-ranges"] == "none"

    assert NAME not in str(response.headers)
    assert str(http_case["root"]) not in str(response.headers)

    assert len(http_case["handles"]) == 1


@pytest.mark.parametrize("mode", ["preview", "download"])
def test_real_http_default_deny(http_case, mode):
    response = request(
        http_case,
        "limited",
        mode=mode,
    )

    assert_protected_error(response, 404)
    assert http_case["handles"] == []


@pytest.mark.parametrize("origin", tuple(PermissionOrigin))
@pytest.mark.parametrize("scope", tuple(PermissionScope))
@pytest.mark.parametrize("mode", ["preview", "download"])
def test_real_http_grant(http_case, origin, scope, mode):
    grant(
        http_case,
        origin,
        scope,
        target_for(http_case, scope),
        PermissionEffect.ALLOW,
    )

    response = request(
        http_case,
        "limited",
        mode=mode,
    )

    assert response.status_code == 200
    assert response.content == PDF


@pytest.mark.parametrize("mode", ["preview", "download"])
@pytest.mark.parametrize("origin", tuple(PermissionOrigin))
def test_real_http_revocation(http_case, mode, origin):
    permission_id = grant(
        http_case,
        origin,
        PermissionScope.RECORD,
        str(http_case["record_id"]),
        PermissionEffect.ALLOW,
    )

    first = request(
        http_case,
        "limited",
        mode=mode,
    )

    assert first.status_code == 200
    assert first.content == PDF

    revoke(http_case, origin, permission_id)

    second = request(
        http_case,
        "limited",
        mode=mode,
    )

    assert_protected_error(second, 404)
    assert len(http_case["handles"]) == 1


@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": ""},
    {"Authorization": "Basic abc"},
    {"Authorization": "Bearer"},
    {"Authorization": "Bearer invalid"},
    {"Authorization": "Bearer abc def"},
    {"Authorization": "Bearer " + "a" * 513},
    [
        ("Authorization", "Bearer abc"),
        ("Authorization", "Bearer def"),
    ],
])
def test_invalid_http_credentials(http_case, headers):
    response = request(
        http_case,
        headers=headers,
    )

    assert_protected_error(response, 401)
    assert http_case["handles"] == []


@pytest.mark.parametrize("key", [
    "token",
    "access_token",
    "session",
    "session_token",
    "authorization",
    "auth",
    "api_key",
    "TOKEN",
])
def test_url_credentials_rejected(http_case, key):
    response = request(
        http_case,
        query="?" + key + "=synthetic",
    )

    assert_protected_error(response, 400)
    assert http_case["handles"] == []


@pytest.mark.parametrize("record_id", [
    0,
    -1,
    9223372036854775807,
    9223372036854775808,
])
def test_invalid_http_record(http_case, record_id):
    response = request(
        http_case,
        record_id=record_id,
    )

    assert_protected_error(response, 404)
    assert http_case["handles"] == []


@pytest.mark.parametrize("mode", ["preview", "download"])
def test_duplicate_file_binding(http_case, mode):
    with write_transaction(http_case["c"]):
        http_case["c"].execute(
            """
            UPDATE main.records
            SET stored=?
            WHERE id=?
            """,
            (NAME.upper(), http_case["other_id"]),
        )

    response = request(http_case, mode=mode)

    assert_protected_error(response, 404)
    assert http_case["handles"] == []


def test_missing_physical_file(http_case):
    http_case["path"].unlink()

    response = request(http_case)

    assert_protected_error(response, 404)


def test_invalid_preview_content(http_case):
    http_case["path"].write_bytes(b"<html>invalid</html>")

    response = request(http_case)

    assert_protected_error(response, 404)
    assert len(http_case["handles"]) == 1


def test_invalid_preview_can_only_download(http_case):
    payload = b"Unvalidated synthetic content"

    http_case["path"].write_bytes(payload)

    response = request(http_case, mode="download")

    assert response.status_code == 200
    assert response.content == payload

    assert response.headers[
        "content-disposition"
    ].startswith("attachment;")


def test_large_http_transfer(http_case):
    http_case["path"].write_bytes(LARGE_PDF)

    response = request(http_case)

    assert response.status_code == 200
    assert response.content == LARGE_PDF

    assert int(response.headers[
        "content-length"
    ]) == len(LARGE_PDF)


def test_range_not_served_as_partial_content(http_case):
    response = request(
        http_case,
        headers={
            "Authorization":
                "Bearer " + http_case["tokens"]["admin"],
            "Range": "bytes=0-5",
        },
    )

    assert response.status_code == 200
    assert response.content == PDF
    assert "content-range" not in response.headers


def test_real_http_disabled_user(http_case):
    with write_transaction(http_case["c"]):
        http_case["c"].execute(
            """
            UPDATE main.users
            SET digest='!disabled'
            WHERE user_id=?
            """,
            (http_case["viewer"],),
        )

    response = request(http_case, "viewer")

    assert response.status_code in (401, 403)
    assert_protected_error(response, response.status_code)
    assert http_case["handles"] == []


def test_real_http_deny_precedence(http_case):
    grant(
        http_case,
        PermissionOrigin.INDIVIDUAL,
        PermissionScope.RECORD,
        str(http_case["record_id"]),
        PermissionEffect.ALLOW,
    )

    assert request(
        http_case, "limited"
    ).status_code == 200

    grant(
        http_case,
        PermissionOrigin.DEPARTMENT,
        PermissionScope.RECORD,
        str(http_case["record_id"]),
        PermissionEffect.DENY,
    )

    assert_protected_error(
        request(http_case, "limited"),
        404,
    )


def direct_response(case):
    return http.AuthorizedFileResponse(
        case["connection_context"],
        case["tokens"]["admin"],
        case["record_id"],
        case["root"],
        "download",
    )


def asgi_scope():
    return {
        "type": "http",
        "asgi": {
            "version": "3.0",
            "spec_version": "2.4",
        },
        "method": "GET",
        "path": "/synthetic",
        "headers": [],
    }


@pytest.mark.parametrize("failure_at", [
    "start",
    "first_chunk",
    "second_chunk",
    "final_body",
])
def test_asgi_send_failure_cleanup(http_case, failure_at):
    http_case["path"].write_bytes(LARGE_PDF)

    async def execute():
        response = direct_response(http_case)
        body_count = 0
        starts = 0

        async def receive():
            await anyio.sleep_forever()

        async def send(message):
            nonlocal body_count, starts

            if message["type"] == "http.response.start":
                starts += 1

                if failure_at == "start":
                    raise OSError("Synthetic transport failure")

            elif message["type"] == "http.response.body":
                if message.get("body"):
                    body_count += 1

                    if (
                        failure_at == "first_chunk"
                        and body_count == 1
                    ):
                        raise OSError("Synthetic transport failure")

                    if (
                        failure_at == "second_chunk"
                        and body_count == 2
                    ):
                        raise OSError("Synthetic transport failure")

                elif failure_at == "final_body":
                    raise OSError("Synthetic transport failure")

        with pytest.raises(
            RuntimeError,
            match="File transfer interrupted",
        ):
            await response(
                asgi_scope(),
                receive,
                send,
            )

        assert starts == 1

    asyncio.run(execute())

    assert len(http_case["handles"]) == 1
    assert http_case["handles"][0].closed

    assert http_case["contexts"] == [
        "enter", "exit"
    ]

    http_case["path"].unlink()


def test_asgi_disconnect_cleanup(http_case):
    http_case["path"].write_bytes(LARGE_PDF)

    async def execute():
        response = direct_response(http_case)

        first_chunk = anyio.Event()
        bodies = []

        async def receive():
            await first_chunk.wait()

            return {"type": "http.disconnect"}

        async def send(message):
            if (
                message["type"] == "http.response.body"
                and message.get("body")
            ):
                bodies.append(message["body"])
                first_chunk.set()

                # Simulate a transport blocked during sending.
                await anyio.sleep_forever()

        with anyio.fail_after(5):
            await response(
                asgi_scope(),
                receive,
                send,
            )

        assert len(bodies) == 1

        assert len(bodies[0]) < len(LARGE_PDF)

    asyncio.run(execute())

    assert len(http_case["handles"]) == 1
    assert http_case["handles"][0].closed

    assert http_case["contexts"] == [
        "enter", "exit"
    ]

    http_case["path"].unlink()


def test_external_task_cancellation_cleanup(http_case):
    http_case["path"].write_bytes(LARGE_PDF)

    async def execute():
        response = direct_response(http_case)
        first_chunk = anyio.Event()

        async def receive():
            await anyio.sleep_forever()

        async def send(message):
            if (
                message["type"] == "http.response.body"
                and message.get("body")
            ):
                first_chunk.set()
                await anyio.sleep_forever()

        async with anyio.create_task_group() as group:
            group.start_soon(
                response,
                asgi_scope(),
                receive,
                send,
            )

            with anyio.fail_after(5):
                await first_chunk.wait()

            group.cancel_scope.cancel()

    asyncio.run(execute())

    assert len(http_case["handles"]) == 1
    assert http_case["handles"][0].closed

    assert http_case["contexts"] == [
        "enter", "exit"
    ]

    http_case["path"].unlink()


def test_internal_error_redaction(http_case, monkeypatch):
    @contextmanager
    def failing_context():
        raise RuntimeError(
            "Synthetic secret internal path"
        )
        yield

    app = FastAPI()

    app.include_router(
        http.create_secure_file_router(
            failing_context,
            http_case["root"],
        )
    )

    http_case["app"] = app

    response = request(http_case)

    assert_protected_error(response, 500)

    assert "Synthetic secret" not in response.text
    assert http_case["handles"] == []
