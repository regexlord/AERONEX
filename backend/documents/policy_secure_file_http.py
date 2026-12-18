"""Central API policy integration for candidate file delivery.

The authorized streaming response retains ownership of the
database connection and physical file handle.

No production router registration.
"""

from fastapi import APIRouter, HTTPException, Request

from backend.permissions.api_policy import (
    ApiPolicyError,
    AccessLevel,
    CredentialMode,
    Operation,
    ResourceGuard,
    get_api_policy,
)

from backend.permissions.effective_route_binding import (
    require_effective_route_binding,
)

from backend.permissions.http_policy_enforcement import (
    extract_http_credentials,
)

from backend.permissions.database_authorization import (
    valid_record_id,
)

from backend.documents.secure_file_http import (
    AuthorizedFileResponse,
    safe_http_exception,
    ERROR_HEADERS,
)

CENTRAL_FILE_POLICY_VERSION = "1.0.1"

PREVIEW_ROUTE = "/api/secure-files/{record_id}/preview"
DOWNLOAD_ROUTE = "/api/secure-files/{record_id}/download"


def require_file_policy(request, route_template):

    if route_template not in (
        PREVIEW_ROUTE,
        DOWNLOAD_ROUTE,
    ):
        raise HTTPException(403, "Access denied")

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

    if (
        policy.access is not AccessLevel.RECORD_PROTECTED
        or policy.credentials is not CredentialMode.BEARER
        or policy.operation is not Operation.READ
        or policy.resource_guard is not ResourceGuard.FILE
    ):
        raise HTTPException(403, "Access denied")

    require_effective_route_binding(
        request,
        route_template,
    )

    return policy


def require_canonical_record_binding(request, record_id):

    if not valid_record_id(record_id):
        raise HTTPException(404, "File unavailable")

    bound_id = request.path_params.get("record_id")

    # Verified FastAPI contract:
    # ASGI path parameters are strings, while the
    # endpoint receives a validated integer.
    #
    # Require the exact canonical decimal representation.
    # Do not coerce arbitrary path values.

    if (
        type(bound_id) is not str
        or bound_id != str(record_id)
    ):
        raise HTTPException(403, "Access denied")

    return record_id


def create_policy_file_response(
    request,
    record_id,
    *,
    connection_context,
    storage_root,
    cookie_name,
    mode,
):

    try:

        if type(mode) is not str:
            raise HTTPException(400, "Invalid request")

        if mode == "preview":
            template = PREVIEW_ROUTE
        elif mode == "download":
            template = DOWNLOAD_ROUTE
        else:
            raise HTTPException(400, "Invalid request")

        policy = require_file_policy(
            request,
            template,
        )

        token = extract_http_credentials(
            request,
            credential_mode=policy.credentials,
            cookie_name=cookie_name,
        )

        require_canonical_record_binding(
            request,
            record_id,
        )

        return AuthorizedFileResponse(
            connection_context,
            token,
            record_id,
            storage_root,
            mode,
        )

    except HTTPException as error:
        raise safe_http_exception(error) from None

    except Exception:
        raise HTTPException(
            500,
            "File delivery failed",
            headers=ERROR_HEADERS,
        ) from None


def create_policy_secure_file_router(
    connection_context,
    storage_root,
    *,
    cookie_name,
):

    if not callable(connection_context):
        raise TypeError("Connection context required")

    router = APIRouter(
        prefix="/api/secure-files",
        tags=["candidate-policy-secure-files"],
    )

    @router.get("/{record_id}/preview")
    async def preview(record_id: int, request: Request):

        return create_policy_file_response(
            request,
            record_id,
            connection_context=connection_context,
            storage_root=storage_root,
            cookie_name=cookie_name,
            mode="preview",
        )

    @router.get("/{record_id}/download")
    async def download(record_id: int, request: Request):

        return create_policy_file_response(
            request,
            record_id,
            connection_context=connection_context,
            storage_root=storage_root,
            cookie_name=cookie_name,
            mode="download",
        )

    return router


# AERONEX 11.11 C.5.C - Desktop secure file adapter

DESKTOP_PREVIEW_ROUTE = "/api/desktop-files/{record_id}/preview"
DESKTOP_DOWNLOAD_ROUTE = "/api/desktop-files/{record_id}/download"


def create_desktop_file_response(
    request,
    record_id,
    *,
    connection_context,
    storage_root,
    cookie_name,
    mode,
):
    try:
        if mode == "preview":
            template = DESKTOP_PREVIEW_ROUTE
        elif mode == "download":
            template = DESKTOP_DOWNLOAD_ROUTE
        else:
            raise HTTPException(400, "Invalid request")

        policy = get_api_policy(
            request.method,
            template,
        )

        if (
            policy.access is not AccessLevel.RECORD_PROTECTED
            or policy.credentials is not CredentialMode.COOKIE
            or policy.operation is not Operation.READ
            or policy.resource_guard is not ResourceGuard.FILE
        ):
            raise HTTPException(403, "Access denied")

        require_effective_route_binding(
            request,
            template,
        )

        token = extract_http_credentials(
            request,
            credential_mode=policy.credentials,
            cookie_name=cookie_name,
        )

        require_canonical_record_binding(
            request,
            record_id,
        )

        return AuthorizedFileResponse(
            connection_context,
            token,
            record_id,
            storage_root,
            mode,
        )

    except ApiPolicyError:
        raise HTTPException(
            403,
            "Access denied",
            headers=ERROR_HEADERS,
        ) from None

    except HTTPException as error:
        raise safe_http_exception(error) from None

    except Exception:
        raise HTTPException(
            500,
            "File delivery failed",
            headers=ERROR_HEADERS,
        ) from None


def create_desktop_file_router(
    connection_context,
    storage_root,
    *,
    cookie_name,
):
    if not callable(connection_context):
        raise TypeError("Connection context required")

    router = APIRouter(
        prefix="/api/desktop-files",
        tags=["desktop-secure-files"],
    )

    @router.get("/{record_id}/preview")
    async def desktop_preview(record_id: int, request: Request):
        return create_desktop_file_response(
            request,
            record_id,
            connection_context=connection_context,
            storage_root=storage_root,
            cookie_name=cookie_name,
            mode="preview",
        )

    @router.get("/{record_id}/download")
    async def desktop_download(record_id: int, request: Request):
        return create_desktop_file_response(
            request,
            record_id,
            connection_context=connection_context,
            storage_root=storage_root,
            cookie_name=cookie_name,
            mode="download",
        )

    return router
