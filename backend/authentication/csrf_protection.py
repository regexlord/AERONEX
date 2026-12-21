
"""Candidate same-origin protection for unsafe HTTP methods."""

import re
from urllib.parse import urlsplit

from starlette.responses import JSONResponse


CSRF_PROTECTION_VERSION = "1.0.0"

SAFE_METHODS = frozenset({
    "GET",
    "HEAD",
    "OPTIONS",
})

ORIGIN_PATTERN = re.compile(
    r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?",
    re.ASCII,
)


def validate_trusted_origin(origin):

    if (
        type(origin) is not str
        or len(origin) > 512
        or ORIGIN_PATTERN.fullmatch(origin) is None
    ):
        raise ValueError("Invalid trusted origin")

    parsed = urlsplit(origin)

    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Invalid trusted origin")

    port = parsed.port

    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid trusted origin")

    if parsed.scheme == "http" and parsed.hostname not in (
        "127.0.0.1",
        "localhost",
    ):
        raise ValueError("HTTPS required")

    if origin != origin.lower():
        raise ValueError("Noncanonical trusted origin")

    if (
        (parsed.scheme == "http" and port == 80)
        or (parsed.scheme == "https" and port == 443)
    ):
        raise ValueError("Noncanonical trusted origin")

    return origin


def header_values(scope, name):

    return tuple(
        value
        for key, value in scope.get("headers", ())
        if key.lower() == name
    )


def is_same_origin_request(scope, trusted_origin):

    origins = header_values(scope, b"origin")

    if len(origins) != 1:
        return False

    if origins[0] != trusted_origin.encode("ascii"):
        return False

    fetch_sites = header_values(
        scope,
        b"sec-fetch-site",
    )

    if fetch_sites and fetch_sites != (
        b"same-origin",
    ):
        return False

    return True


class SameOriginProtection:

    def __init__(self, app, *, trusted_origin):

        self.app = app

        self.trusted_origin = (
            validate_trusted_origin(trusted_origin)
        )

    async def __call__(self, scope, receive, send):

        if scope.get("type") != "http":

            await self.app(scope, receive, send)
            return

        if scope.get("method") in SAFE_METHODS:

            await self.app(scope, receive, send)
            return

        if not is_same_origin_request(
            scope,
            self.trusted_origin,
        ):

            response = JSONResponse(
                {"detail": "Request origin rejected"},
                status_code=403,
                headers={
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                },
            )

            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)
