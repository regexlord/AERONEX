
"""Audited enterprise department management.

All operations are bound to explicit server-side routes.
Client payloads cannot specify the acting administrator.
"""

from contextlib import closing
from dataclasses import asdict

from fastapi import APIRouter, HTTPException, Request
from fastapi.encoders import jsonable_encoder

from backend.database.db import db
from backend.authentication.auth import auth

from backend.permissions.http_permission_payload import (
    read_bounded_json,
    require_request_binding,
)

from backend.permissions.api_policy import ResourceGuard
from backend.permissions.http_policy_enforcement import execute_http_policy

from backend.permissions.http_permission_adapters import (
    require_permission_context,
)

from backend.permissions.http_permission_listing import (
    require_permission_read_context,
    list_permission_history,
    validate_username,
)

from backend.permissions.strict_permission_payload import (
    PayloadValidationError,
    decode_json_object,
    validate_fields,
)

from backend.permissions.departments import (
    validate_identity,
    normalize_department_name,
    validate_description,
)

from backend.permissions.department_repository import get_department

from backend.permissions.audited_departments import (
    create_audited_department,
    edit_audited_department,
    set_audited_department_status,
    change_audited_membership,
)

router = APIRouter()


def invalid():
    raise HTTPException(400, "Invalid management payload")


async def read_payload(request, required, optional=()):
    raw = await read_bounded_json(request)

    try:
        data = decode_json_object(raw)

        validate_fields(
            data,
            frozenset(required),
            frozenset(optional),
        )

        return data

    except PayloadValidationError:
        invalid()


def identity(value):
    try:
        return validate_identity(value)
    except ValueError:
        invalid()


def department_name(value):
    try:
        return normalize_department_name(value)
    except ValueError:
        invalid()


def description(value):
    try:
        return validate_description(value)
    except ValueError:
        invalid()


def department_projection(value):

    if value is None:
        raise RuntimeError("Department unavailable")

    return jsonable_encoder(asdict(value))


def execute(request, route, operation, *, write):

    with closing(db()) as connection:

        return execute_http_policy(
            request,
            connection,
            route_template=route,
            cookie_name="session",
            resource_guard=ResourceGuard.PERMISSION,
            resource_check=(
                require_permission_context
                if write
                else require_permission_read_context
            ),
            operation=operation,
        )


@router.get("/api/management/departments")
def department_list(request: Request):

    auth(request, True)

    def operation(connection, actor):

        rows = connection.execute(
            "SELECT department_id FROM main.departments "
            "ORDER BY name_key,department_id"
        ).fetchall()

        departments = [
            department_projection(
                get_department(connection, row[0])
            )
            for row in rows
        ]

        return {"departments": departments}

    return execute(
        request,
        "/api/management/departments",
        operation,
        write=False,
    )


@router.post("/api/management/departments/create")
async def department_create(request: Request):

    auth(request, True)

    require_request_binding(
        request,
        route_template='/api/management/departments/create',
        cookie_name='session',
        method='POST',
    )

    data = await read_payload(
        request, ("name",), ("description",)
    )

    name = department_name(data["name"])
    detail = description(data.get("description", ""))

    def operation(connection, actor):

        result = create_audited_department(
            connection,
            actor["user_id"],
            name,
            description=detail,
        )

        return department_projection(result)

    return execute(
        request,
        "/api/management/departments/create",
        operation,
        write=True,
    )


@router.post("/api/management/departments/edit")
async def department_edit(request: Request):

    auth(request, True)

    require_request_binding(
        request,
        route_template='/api/management/departments/edit',
        cookie_name='session',
        method='POST',
    )

    data = await read_payload(
        request,
        ("department_id",),
        ("name", "description"),
    )

    department_id = identity(data["department_id"])

    if "name" not in data and "description" not in data:
        invalid()

    changes = {}

    if "name" in data:
        changes["name"] = department_name(data["name"])

    if "description" in data:
        changes["description"] = description(
            data["description"]
        )

    def operation(connection, actor):

        result = edit_audited_department(
            connection,
            actor["user_id"],
            department_id,
            **changes,
        )

        return department_projection(result)

    return execute(
        request,
        "/api/management/departments/edit",
        operation,
        write=True,
    )


@router.post("/api/management/departments/status")
async def department_status(request: Request):

    auth(request, True)

    require_request_binding(
        request,
        route_template='/api/management/departments/status',
        cookie_name='session',
        method='POST',
    )

    data = await read_payload(
        request, ("department_id", "active")
    )

    department_id = identity(data["department_id"])
    active = data["active"]

    if type(active) is not bool:
        invalid()

    def operation(connection, actor):

        result = set_audited_department_status(
            connection,
            actor["user_id"],
            department_id,
            active,
        )

        return department_projection(result)

    return execute(
        request,
        "/api/management/departments/status",
        operation,
        write=True,
    )


@router.post("/api/management/departments/membership")
async def department_membership(request: Request):

    auth(request, True)

    require_request_binding(
        request,
        route_template='/api/management/departments/membership',
        cookie_name='session',
        method='POST',
    )

    data = await read_payload(
        request, ("user_id", "department_id")
    )

    user_id = identity(data["user_id"])

    department_id = (
        None
        if data["department_id"] is None
        else identity(data["department_id"])
    )

    def operation(connection, actor):

        return change_audited_membership(
            connection,
            actor["user_id"],
            user_id,
            department_id,
        )

    return execute(
        request,
        "/api/management/departments/membership",
        operation,
        write=True,
    )


@router.get("/api/management/permissions/history/{username}")
def permission_history(request: Request, username: str):

    auth(request, True)

    subject = validate_username(username)

    def operation(connection, actor):
        return list_permission_history(connection, subject)

    result = execute(
        request,
        "/api/management/permissions/history/{username}",
        operation,
        write=False,
    )

    if result is None:
        raise HTTPException(404, "Subject unavailable")

    return result
