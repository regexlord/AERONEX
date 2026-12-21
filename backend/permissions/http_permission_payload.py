"""Bounded HTTP permission payload adapters.

Candidate integration only.

Database connections remain owned by the calling endpoint.
Existing permission adapters retain transaction ownership.
"""

import re

from fastapi import HTTPException

from backend.permissions.strict_permission_payload import (
    MAX_PAYLOAD_BYTES,
    PayloadValidationError,
    decode_grant_payload,
    decode_revoke_payload,
)

from backend.permissions.http_permission_adapters import (
    grant_http_permission,
    revoke_http_permission,
)

from backend.permissions.http_policy_enforcement import (
    extract_http_credentials,
)

from backend.permissions.effective_route_binding import (
    require_effective_route_binding,
)

from backend.permissions.api_policy import (
    CredentialMode,
)

HTTP_PAYLOAD_VERSION = "1.0.0"

GRANT_ROUTE = "/api/permissions/grant"

REVOKE_ROUTE = "/api/permissions/{permission_id}"

CONTENT_TYPE_PATTERN = re.compile(
    r"application/json"
    r"(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*utf-8)?",
    re.ASCII | re.IGNORECASE,
)

DECIMAL_PATTERN = re.compile(
    r"(?:0|[1-9][0-9]*)",
    re.ASCII,
)


def invalid_request():
    raise HTTPException(
        400,
        "Invalid permission payload",
    )


def oversized_request():
    raise HTTPException(
        413,
        "Request payload too large",
    )


def require_json_content_type(request):

    values = request.headers.getlist(
        "content-type"
    )

    if (
        len(values) != 1
        or CONTENT_TYPE_PATTERN.fullmatch(
            values[0].strip()
        ) is None
    ):
        raise HTTPException(
            415,
            "Unsupported media type",
        )

    encodings = request.headers.getlist(
        "content-encoding"
    )

    if encodings and (
        len(encodings) != 1
        or encodings[0].strip().lower() != "identity"
    ):
        raise HTTPException(
            415,
            "Unsupported content encoding",
        )


def declared_content_length(request):

    values = request.headers.getlist(
        "content-length"
    )

    if not values:
        return None

    if len(values) != 1:
        invalid_request()

    value = values[0]

    if DECIMAL_PATTERN.fullmatch(value) is None:
        invalid_request()

    if len(value) > 10:
        oversized_request()

    length = int(value)

    if length > MAX_PAYLOAD_BYTES:
        oversized_request()

    return length


async def read_bounded_json(request):

    require_json_content_type(request)

    expected = declared_content_length(
        request
    )

    result = bytearray()

    try:

        async for chunk in request.stream():

            if type(chunk) is not bytes:
                invalid_request()

            if (
                len(result) + len(chunk)
                > MAX_PAYLOAD_BYTES
            ):
                oversized_request()

            result.extend(chunk)

    except HTTPException:
        raise

    except Exception:
        invalid_request()

    if (
        expected is not None
        and expected != len(result)
    ):
        invalid_request()

    if not result:
        invalid_request()

    return bytes(result)


def require_request_binding(
    request,
    route_template,
    cookie_name,
    method,
):

    if request.method != method:
        raise HTTPException(
            403,
            "Access denied",
        )

    require_effective_route_binding(
        request,
        route_template,
    )

    # Credential syntax and ambiguity are checked
    # before reading the body. Actual session and
    # role authorization remains transaction-bound.

    extract_http_credentials(
        request,
        credential_mode=CredentialMode.COOKIE,
        cookie_name=cookie_name,
    )


def require_permission_identity(
    request,
    permission_id,
):

    if (
        type(permission_id) is not int
        or not 1 <= permission_id <= 2**63 - 1
    ):
        invalid_request()

    bound = request.path_params.get(
        "permission_id"
    )

    if (
        type(bound) is not str
        or bound != str(permission_id)
    ):
        invalid_request()


async def grant_permission_json(
    request,
    connection,
    *,
    cookie_name,
):

    require_request_binding(
        request,
        GRANT_ROUTE,
        cookie_name,
        "POST",
    )

    raw = await read_bounded_json(
        request
    )

    try:

        payload = decode_grant_payload(
            raw
        )

    except PayloadValidationError:
        invalid_request()

    return grant_http_permission(
        request,
        connection,
        cookie_name=cookie_name,
        **payload,
    )


async def revoke_permission_json(
    request,
    connection,
    *,
    cookie_name,
    permission_id,
):

    require_request_binding(
        request,
        REVOKE_ROUTE,
        cookie_name,
        "DELETE",
    )

    require_permission_identity(
        request,
        permission_id,
    )

    raw = await read_bounded_json(
        request
    )

    try:

        payload = decode_revoke_payload(
            raw,
            permission_id,
        )

    except PayloadValidationError:
        invalid_request()

    return revoke_http_permission(
        request,
        connection,
        cookie_name=cookie_name,
        **payload,
    )
