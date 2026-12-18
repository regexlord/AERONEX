"""Bounded login request bodies before JSON parsing."""

from starlette.responses import JSONResponse


REQUEST_PROTECTION_VERSION = "1.0.0"

MAX_LOGIN_BODY_BYTES = 16 * 1024


class LoginRequestProtection:

    def __init__(
        self,
        app,
        max_body_bytes=MAX_LOGIN_BODY_BYTES
    ):

        if (
            type(max_body_bytes) is not int
            or max_body_bytes <= 0
        ):
            raise ValueError("Invalid request body limit")

        self.app = app
        self.max_body_bytes = max_body_bytes

    @staticmethod
    async def _reject(
        scope, receive, send, status, detail
    ):

        response = JSONResponse(
            {"detail": detail},
            status_code=status,
            headers={"Cache-Control": "no-store"}
        )

        await response(scope, receive, send)

    async def __call__(
        self, scope, receive, send
    ):

        if (
            scope["type"] != "http"
            or scope.get("method") != "POST"
            or scope.get("path", "").rstrip("/") != "/api/login"
        ):

            await self.app(scope, receive, send)
            return

        lengths = [
            value
            for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]

        declared = None

        if lengths:

            if (
                len(lengths) != 1
                or not lengths[0]
                or not lengths[0].isdigit()
                or len(lengths[0]) > 20
            ):

                await self._reject(
                    scope, receive, send,
                    400, "Invalid Content-Length"
                )

                return

            declared = int(lengths[0])

            if declared > self.max_body_bytes:

                await self._reject(
                    scope, receive, send,
                    413, "Login request too large"
                )

                return

        body = bytearray()

        while True:

            message = await receive()

            if message["type"] == "http.disconnect":
                return

            if message["type"] != "http.request":

                await self._reject(
                    scope, receive, send,
                    400, "Invalid request body"
                )

                return

            chunk = message.get("body", b"")

            if len(body) + len(chunk) > self.max_body_bytes:

                await self._reject(
                    scope, receive, send,
                    413, "Login request too large"
                )

                return

            body.extend(chunk)

            if not message.get("more_body", False):
                break

        if declared is not None and declared != len(body):

            await self._reject(
                scope, receive, send,
                400, "Invalid request body length"
            )

            return

        delivered = False

        async def replay():

            nonlocal delivered

            if not delivered:

                delivered = True

                return {
                    "type": "http.request",
                    "body": bytes(body),
                    "more_body": False
                }

            return await receive()

        await self.app(scope, replay, send)
