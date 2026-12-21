
"""Candidate HTTP Host, Origin and CORS boundary."""

from urllib.parse import urlsplit

from starlette.responses import JSONResponse

from backend.authentication.csrf_protection import (
    SameOriginProtection,
    validate_trusted_origin,
    header_values,
)


HTTP_BOUNDARY_VERSION = "1.0.0"


def trusted_authority(origin):

    origin = validate_trusted_origin(origin)

    parsed = urlsplit(origin)

    return parsed.netloc.encode("ascii")


def reject_response():

    return JSONResponse(
        {"detail": "Request boundary rejected"},
        status_code=403,
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


class HttpBoundary:

    def __init__(self, app, *, trusted_origin):

        self.trusted_origin = (
            validate_trusted_origin(trusted_origin)
        )

        self.authority = trusted_authority(
            self.trusted_origin
        )

        self.origin_bytes = (
            self.trusted_origin.encode("ascii")
        )

        self.app = SameOriginProtection(
            app,
            trusted_origin=self.trusted_origin,
        )

    async def __call__(self, scope, receive, send):

        scope_type = scope.get("type")

        if scope_type == "websocket":

            await send({
                "type": "websocket.close",
                "code": 1008,
            })

            return

        if scope_type != "http":

            await self.app(scope, receive, send)
            return

        hosts = header_values(scope, b"host")

        if hosts != (self.authority,):

            await reject_response()(
                scope, receive, send
            )

            return

        origins = header_values(scope, b"origin")

        if origins and origins != (
            self.origin_bytes,
        ):

            await reject_response()(
                scope, receive, send
            )

            return

        preflight_headers = (
            header_values(
                scope,
                b"access-control-request-method",
            )
            or header_values(
                scope,
                b"access-control-request-headers",
            )
            or header_values(
                scope,
                b"access-control-request-private-network",
            )
        )

        if preflight_headers:

            await reject_response()(
                scope, receive, send
            )

            return

        async def protected_send(message):

            if message.get("type") == (
                "http.response.start"
            ):

                message = dict(message)

                message["headers"] = [
                    (key, value)
                    for key, value
                    in message.get("headers", ())
                    if not key.lower().startswith(
                        b"access-control-"
                    )
                ]

            await send(message)

        await self.app(
            scope,
            receive,
            protected_send,
        )
