"""Isolated approval HTTP integration candidate."""

from uuid import UUID

from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from backend.authentication.auth import auth
from backend.database.db import db
from backend.database.provider import sqlite3

from backend.permissions.http_permission_payload import (
    read_bounded_json,
)
from backend.permissions.strict_permission_payload import (
    PayloadValidationError,
    decode_json_object,
)

from backend.operations.approval_requests import (
    submit_approval_request,
    list_approval_requests,
)

from backend.operations.approval_engine import (
    ApprovalDenied,
    ApprovalConflict,
    ApprovalUnavailable,
    decide_approval_request,
)

from backend.database.approval_schema_v5 import (
    verify_approval_schema,
)

from backend.permissions.department_association import (
    DepartmentAssociationError,
)

PREFIX = "/api/operations"

NO_STORE = {"Cache-Control": "no-store"}

ROUTES = (
    ("GET", "/approval_requests"),
    ("POST", "/approval_requests"),
    ("POST", "/approval_decisions"),
    ("POST", "/approval_grants"),
    ("POST", "/approval_grant_revocations"),
)


def _response(payload, status=200):
    return JSONResponse(
        payload,
        status_code=status,
        headers=NO_STORE,
    )


def _error(status, message):
    return HTTPException(
        status,
        message,
        headers=NO_STORE,
    )


def _identity(value, allow_hex=False):
    if type(value) is not str:
        raise _error(422, "Invalid identity")

    try:
        parsed = UUID(value)
    except (ValueError, TypeError, AttributeError):
        raise _error(422, "Invalid identity") from None

    accepted = (str(parsed), parsed.hex) if allow_hex else (str(parsed),)

    if value not in accepted:
        raise _error(422, "Invalid identity")

    return value


def _reason(value):
    if (
        type(value) is not str
        or not 1 <= len(value.strip()) <= 1000
        or any(
            ord(char) < 32 or 127 <= ord(char) <= 159
            for char in value
        )
    ):
        raise _error(422, "Invalid reason")

    return value


def _fields(payload, required, optional=()):
    if (
        type(payload) is not dict
        or not set(required).issubset(payload)
        or not set(payload).issubset(
            set(required) | set(optional)
        )
    ):
        raise _error(422, "Invalid payload fields")


async def _payload(req):
    try:
        raw = await read_bounded_json(req)
    except HTTPException as exc:
        messages = {
            400: "Invalid request",
            413: "Payload too large",
            415: "Unsupported media type",
            422: "Invalid request values",
        }
        status = exc.status_code
        if status not in messages:
            raise
        raise _error(status, messages[status]) from None

    try:
        payload = decode_json_object(raw)
    except PayloadValidationError:
        raise _error(400, "Invalid JSON payload") from None

    return payload


def _page(req):
    values = {}

    for key, value in req.query_params.multi_items():
        if key not in ("limit", "offset") or key in values:
            raise _error(422, "Invalid query fields")

        if (
            not value
            or len(value) > 7
            or not value.isascii()
            or not value.isdecimal()
        ):
            raise _error(422, "Invalid pagination")

        values[key] = int(value)

    limit = values.get("limit", 100)
    offset = values.get("offset", 0)

    if not 1 <= limit <= 500 or not 0 <= offset <= 1000000:
        raise _error(422, "Invalid pagination")

    return limit, offset


def _authorize(req, route, method, policy_guard):
    actor = auth(req, True)
    policy_guard(req, PREFIX + route, method, actor)

    token = req.cookies.get("session", "")

    if not token:
        raise _error(401, "Invalid session")

    return token


def _execute(operation, token, *args):
    try:
        with db() as connection:
            if connection.in_transaction:
                raise _error(503, "Approval unavailable")

            return operation(connection, token, *args)

    except HTTPException as exc:
        messages = {
            400: "Invalid request",
            401: "Invalid session",
            403: "Access denied",
            404: "Resource unavailable",
            409: "Approval conflict",
            413: "Payload too large",
            415: "Unsupported media type",
            422: "Invalid request values",
            503: "Approval unavailable",
        }

        status = exc.status_code

        if status not in messages:
            status = 503

        raise _error(status, messages[status]) from None

    except ApprovalDenied:
        raise _error(403, "Access denied") from None

    except ApprovalConflict:
        raise _error(409, "Approval conflict") from None

    except ApprovalUnavailable:
        raise _error(503, "Approval unavailable") from None

    except DepartmentAssociationError:
        raise _error(403, "Access denied") from None

    except sqlite3.IntegrityError:
        raise _error(409, "Approval conflict") from None

    except Exception:
        raise _error(503, "Approval unavailable") from None


def register_approval_routes(router, policy_guard):

    def approval_list(req: Request):
        token = _authorize(
            req, "/approval_requests", "GET", policy_guard
        )

        limit, offset = _page(req)

        rows = _execute(
            list_approval_requests, token, limit, offset
        )

        return _response({
            "items": rows,
            "limit": limit,
            "offset": offset,
        })

    async def approval_submit(req: Request):
        token = await run_in_threadpool(
            _authorize,
            req,
            "/approval_requests",
            "POST",
            policy_guard,
        )

        payload = await _payload(req)

        _fields(payload, ("leave_request_id",))

        leave_id = _identity(
            payload["leave_request_id"], allow_hex=True
        )

        result = await run_in_threadpool(
            _execute,
            submit_approval_request,
            token,
            leave_id,
        )

        return _response(result, 201)

    async def approval_decision(req: Request):
        token = await run_in_threadpool(
            _authorize,
            req,
            "/approval_decisions",
            "POST",
            policy_guard,
        )

        payload = await _payload(req)

        _fields(
            payload,
            ("approval_request_id", "action", "reason"),
        )

        request_id = _identity(
            payload["approval_request_id"]
        )

        action = payload["action"]

        if (
            type(action) is not str
            or action not in (
                "APPROVED", "REJECTED", "CANCELLED"
            )
        ):
            raise _error(422, "Invalid approval action")

        reason = _reason(payload["reason"])

        decision_id = await run_in_threadpool(
            _execute,
            decide_approval_request,
            token,
            request_id,
            action,
            reason,
        )

        return _response({
            "id": decision_id,
            "approval_request_id": request_id,
            "decision": action,
        }, 201)

    async def approval_grant(req: Request):
        await run_in_threadpool(
            _authorize,
            req,
            "/approval_grants",
            "POST",
            policy_guard,
        )

        payload = await _payload(req)

        _fields(
            payload,
            (
                "subject_id",
                "department_id",
                "action",
                "effect",
                "reason",
            ),
            ("starts_at", "expires_at"),
        )

        # Institutional authority has not been established.
        # No management mutation may be reached.
        raise _error(403, "Access denied")

    async def approval_grant_revoke(req: Request):
        await run_in_threadpool(
            _authorize,
            req,
            "/approval_grant_revocations",
            "POST",
            policy_guard,
        )

        payload = await _payload(req)

        _fields(payload, ("grant_id", "reason"))

        # Institutional authority has not been established.
        raise _error(403, "Access denied")

    router.add_api_route(
        "/approval_requests",
        approval_list,
        methods=["GET"],
    )

    router.add_api_route(
        "/approval_requests",
        approval_submit,
        methods=["POST"],
        status_code=201,
    )

    router.add_api_route(
        "/approval_decisions",
        approval_decision,
        methods=["POST"],
        status_code=201,
    )

    router.add_api_route(
        "/approval_grants",
        approval_grant,
        methods=["POST"],
        status_code=201,
    )

    router.add_api_route(
        "/approval_grant_revocations",
        approval_grant_revoke,
        methods=["POST"],
        status_code=201,
    )
