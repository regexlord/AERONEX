"""Candidate HTTP file endpoints.

Not registered in the production application.
"""

import re

import anyio

from fastapi import APIRouter, HTTPException, Request
from starlette.responses import Response

from backend.documents.authorized_http_delivery import (
    open_authorized_http_file,
)

HTTP_ENDPOINT_VERSION = "1.0.0"

BEARER_PATTERN = re.compile(
    r"Bearer ([A-Za-z0-9._~+/\-=]{1,512})",
    re.ASCII | re.IGNORECASE,
)

ERROR_HEADERS = {
    "Cache-Control": "private, no-store, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}

FORBIDDEN_QUERY_KEYS = frozenset({
    "token",
    "access_token",
    "session",
    "session_token",
    "authorization",
    "auth",
    "api_key",
})


def extract_bearer_token(request):
    for key in request.query_params.keys():
        if key.lower() in FORBIDDEN_QUERY_KEYS:
            raise HTTPException(
                400,
                detail="Invalid request",
                headers=ERROR_HEADERS,
            )

    values = request.headers.getlist("authorization")

    if len(values) != 1:
        raise HTTPException(
            401,
            detail="Authentication required",
            headers={
                **ERROR_HEADERS,
                "WWW-Authenticate": "Bearer",
            },
        )

    match = BEARER_PATTERN.fullmatch(values[0])

    if match is None:
        raise HTTPException(
            401,
            detail="Authentication required",
            headers={
                **ERROR_HEADERS,
                "WWW-Authenticate": "Bearer",
            },
        )

    return match.group(1)


def safe_http_exception(error):
    status = error.status_code

    messages = {
        400: "Invalid request",
        401: "Authentication required",
        403: "Access denied",
        404: "File unavailable",
    }

    if status not in messages:
        status = 500

    headers = dict(ERROR_HEADERS)

    if status == 401:
        headers["WWW-Authenticate"] = "Bearer"

    return HTTPException(
        status_code=status,
        detail=messages.get(
            status,
            "File delivery failed",
        ),
        headers=headers,
    )


class AuthorizedFileResponse(Response):
    """Own resources throughout the complete ASGI response."""

    def __init__(
        self,
        connection_context,
        token,
        record_id,
        storage_root,
        mode,
    ):
        super().__init__(content=b"", status_code=200)

        self.connection_context = connection_context
        self.token = token
        self.record_id = record_id
        self.storage_root = storage_root
        self.mode = mode

    async def __call__(self, scope, receive, send):
        started = False

        try:
            # The factory must return a fresh, request-owned
            # connection context in production.
            with self.connection_context() as connection:

                with open_authorized_http_file(
                    connection,
                    self.token,
                    self.record_id,
                    storage_root=self.storage_root,
                    mode=self.mode,
                ) as delivery:

                    headers = [
                        (
                            name.lower().encode("ascii"),
                            value.encode("ascii"),
                        )
                        for name, value
                        in delivery.policy.headers
                    ]

                    headers.append((
                        b"content-type",
                        delivery.policy.media_type.encode(
                            "ascii"
                        ),
                    ))

                    async with anyio.create_task_group() as group:

                        async def watch_disconnect():
                            while True:
                                message = await receive()

                                if message["type"] == "http.disconnect":
                                    group.cancel_scope.cancel()
                                    return

                        group.start_soon(watch_disconnect)

                        try:
                            await anyio.lowlevel.checkpoint()

                            started = True

                            await send({
                                "type": "http.response.start",
                                "status": 200,
                                "headers": headers,
                            })

                            for chunk in delivery.iter_chunks():
                                await anyio.lowlevel.checkpoint()

                                await send({
                                    "type": "http.response.body",
                                    "body": chunk,
                                    "more_body": True,
                                })

                            await send({
                                "type": "http.response.body",
                                "body": b"",
                                "more_body": False,
                            })

                        finally:
                            group.cancel_scope.cancel()

        except HTTPException as error:
            if started:
                raise

            raise safe_http_exception(error) from None

        except Exception:
            if started:
                # Do not attempt a second HTTP response after
                # response headers have already been sent.
                raise RuntimeError(
                    "File transfer interrupted"
                ) from None

            raise HTTPException(
                500,
                detail="File delivery failed",
                headers=ERROR_HEADERS,
            ) from None


def create_secure_file_router(
    connection_context,
    storage_root,
):
    if not callable(connection_context):
        raise TypeError("Connection context required")

    router = APIRouter(
        prefix="/api/secure-files",
        tags=["candidate-secure-files"],
    )

    @router.get("/{record_id}/preview")
    async def preview(record_id: int, request: Request):
        token = extract_bearer_token(request)

        return AuthorizedFileResponse(
            connection_context,
            token,
            record_id,
            storage_root,
            "preview",
        )

    @router.get("/{record_id}/download")
    async def download(record_id: int, request: Request):
        token = extract_bearer_token(request)

        return AuthorizedFileResponse(
            connection_context,
            token,
            record_id,
            storage_root,
            "download",
        )

    return router
