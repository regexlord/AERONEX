
"""Advanced permission management router.

Candidate only. Production registration requires
policy, CSRF and runtime verification.
"""

from contextlib import closing

from fastapi import APIRouter, HTTPException, Request

from backend.database.db import db
from backend.authentication.auth import auth

from backend.permissions.http_permission_payload import (
    read_bounded_json,
    require_request_binding,
)

from backend.permissions.http_permission_adapters import (
    grant_http_permission,
    revoke_http_permission,
)

from backend.permissions.strict_permission_payload import (
    PayloadValidationError,
    decode_json_object,
    decode_grant_payload,
    validate_revoke_payload,
)

router = APIRouter()


async def read_permission_payload(request):
    return await read_bounded_json(request)


@router.post("/api/management/permissions/grant")
async def advanced_permission_grant(request: Request):

    auth(request, True)

    require_request_binding(
        request,
        route_template='/api/management/permissions/grant',
        cookie_name='session',
        method='POST',
    )

    raw = await read_permission_payload(request)

    try:
        payload = decode_grant_payload(raw)

    except PayloadValidationError:
        raise HTTPException(
            400, "Invalid permission payload"
        ) from None

    with closing(db()) as connection:

        return grant_http_permission(
            request,
            connection,
            cookie_name="session",
            route_template=(
                "/api/management/permissions/grant"
            ),
            **payload,
        )


@router.post("/api/management/permissions/revoke")
async def advanced_permission_revoke(request: Request):

    auth(request, True)

    require_request_binding(
        request,
        route_template='/api/management/permissions/revoke',
        cookie_name='session',
        method='POST',
    )

    raw = await read_permission_payload(request)

    try:
        data = decode_json_object(raw)

        if "permission_id" not in data:
            raise PayloadValidationError(
                "Missing permission identity"
            )

        permission_id = data.pop("permission_id")

        payload = validate_revoke_payload(
            data,
            permission_id,
        )

    except PayloadValidationError:
        raise HTTPException(
            400, "Invalid permission payload"
        ) from None

    with closing(db()) as connection:

        return revoke_http_permission(
            request,
            connection,
            cookie_name="session",
            route_template=(
                "/api/management/permissions/revoke"
            ),
            **payload,
        )
