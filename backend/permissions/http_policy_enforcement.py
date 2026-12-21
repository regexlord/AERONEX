"""Candidate HTTP credential and transaction policy adapter.

Route templates and cookie names must be supplied by trusted
server-side adapters, never by client request parameters.

Public routes, logout, streaming responses and physical file
operations require dedicated endpoint adapters.
"""

import re

from fastapi import HTTPException

from backend.permissions.api_policy import (
    CredentialMode,
    ResourceGuard,
)

from backend.permissions.transaction_policy_guard import (
    resolve_transaction_policy,
    execute_transaction_policy,
)

HTTP_POLICY_VERSION = "1.1.0"

TOKEN_PATTERN = re.compile(
    r"[A-Za-z0-9._~+/-]{1,512}={0,2}",
    re.ASCII,
)

COOKIE_NAME_PATTERN = re.compile(
    r"[A-Za-z0-9_-]{1,128}",
    re.ASCII,
)

BEARER_PATTERN = re.compile(
    r"Bearer ([A-Za-z0-9._~+/-]{1,512}={0,2})",
    re.ASCII | re.IGNORECASE,
)

FORBIDDEN_QUERY_KEYS = frozenset({
    "token",
    "access_token",
    "session_token",
    "session",
    "authorization",
    "bearer",
    "auth_token",
    "api_key",
    "apikey",
    "sid",
})


def deny_credentials():
    raise HTTPException(
        401,
        "Authentication required",
    )


def validate_cookie_name(name):
    if (
        type(name) is not str
        or COOKIE_NAME_PATTERN.fullmatch(name) is None
    ):
        raise HTTPException(
            503,
            "Operation unavailable",
        )

    return name


def validate_token(token):
    if (
        type(token) is not str
        or TOKEN_PATTERN.fullmatch(token) is None
    ):
        deny_credentials()

    return token


def reject_query_credentials(request, cookie_name):
    forbidden = (
        FORBIDDEN_QUERY_KEYS
        | {cookie_name.casefold()}
    )

    for key, value in request.query_params.multi_items():
        normalized = key.strip().casefold()

        if normalized in forbidden:
            deny_credentials()


def read_cookie_token(request, cookie_name):
    matches = []

    headers = request.headers.getlist("cookie")

    if sum(len(value) for value in headers) > 16384:
        deny_credentials()

    for header in headers:
        for item in header.split(";"):

            item = item.strip()

            if not item:
                continue

            name, separator, value = item.partition("=")

            if name.strip() != cookie_name:
                continue

            if not separator or name != cookie_name:
                deny_credentials()

            matches.append(value)

    if len(matches) > 1:
        deny_credentials()

    if not matches:
        return None

    return validate_token(matches[0])


def read_bearer_token(request):
    headers = request.headers.getlist("authorization")

    if not headers:
        return None

    if len(headers) != 1:
        deny_credentials()

    value = headers[0]

    if len(value) > 1024:
        deny_credentials()

    match = BEARER_PATTERN.fullmatch(value)

    if match is None:
        deny_credentials()

    return validate_token(match.group(1))


def extract_http_credentials(
    request,
    *,
    credential_mode,
    cookie_name,
):
    validate_cookie_name(cookie_name)

    if type(credential_mode) is not CredentialMode:
        deny_credentials()

    if credential_mode not in (
        CredentialMode.COOKIE,
        CredentialMode.BEARER,
    ):
        deny_credentials()

    reject_query_credentials(request, cookie_name)

    cookie_token = read_cookie_token(
        request,
        cookie_name,
    )

    bearer_token = read_bearer_token(request)

    if (
        cookie_token is not None
        and bearer_token is not None
    ):
        deny_credentials()

    if credential_mode is CredentialMode.COOKIE:
        if cookie_token is None or bearer_token is not None:
            deny_credentials()

        return cookie_token

    if bearer_token is None or cookie_token is not None:
        deny_credentials()

    return bearer_token


def execute_http_policy(
    request,
    connection,
    *,
    route_template,
    cookie_name,
    operation,
    resource_guard=ResourceGuard.NONE,
    resource_check=None,
):
    """Run an explicitly bound, trusted HTTP endpoint operation.

    This adapter is not middleware and must not replace resource
    authorization or dedicated streaming response handling.
    """

    from backend.permissions.api_policy import (
        ApiPolicyError,
        get_api_policy,
    )

    try:
        policy = get_api_policy(
            request.method,
            route_template,
        )
    except ApiPolicyError:
        raise HTTPException(
            403,
            "Access denied",
        ) from None

    resolve_transaction_policy(
        request.method,
        route_template,
        policy.credentials,
    )

    from backend.permissions.effective_route_binding import (
        require_effective_route_binding,
    )

    require_effective_route_binding(
        request,
        route_template,
    )

    token = extract_http_credentials(
        request,
        credential_mode=policy.credentials,
        cookie_name=cookie_name,
    )

    return execute_transaction_policy(
        connection,
        token,
        method=request.method,
        route_template=route_template,
        credential_mode=policy.credentials,
        operation=operation,
        resource_guard=resource_guard,
        resource_check=resource_check,
    )
