
from fastapi import APIRouter, HTTPException, Request
from starlette.responses import JSONResponse

from starlette.concurrency import run_in_threadpool

from backend.permissions.api_policy import (
    AccessLevel,
    CredentialMode,
    Operation,
    role_is_eligible,
)
from backend.permissions.transaction_policy_guard import (
    resolve_transaction_policy,
)
from backend.permissions.http_permission_payload import (
    require_request_binding,
    read_bounded_json,
)
from backend.permissions.strict_permission_payload import (
    PayloadValidationError,
    decode_json_object,
)


from backend.authentication.auth import auth, sessions
from backend.authentication.database_errors import (
    AuthenticationDatabaseRoute,
)
from backend.database.db import db
from backend.database.provider import sqlite3
from backend.database.transactions import (
    read_transaction,
    write_transaction,
)
from backend.audit.logger import log_event
from backend.database.operations_schema_v5 import (
    OperationsSchemaError,
)
from backend.operations.service import (
    create_record,
    list_records,
    list_external_relations,
)

router = APIRouter(
    prefix="/api/operations",
    route_class=AuthenticationDatabaseRoute,
)

def record_failure(actor, action, result):
    with db() as connection:
        with write_transaction(connection) as c:
            log_event(
                c,
                actor=actor,
                module="operations",
                action=action,
                result=result,
                details="Operations request rejected",
            )

def operations_list(
    resource: str,
    req: Request,
    limit: int = 100,
    offset: int = 0,
):
    actor = auth(req, True)

    try:
        with db() as connection:
            with sessions.coordination():
                with read_transaction(connection) as c:
                    rows = list_records(
                        c, req, actor, resource,
                        limit=limit, offset=offset,
                    )

        return JSONResponse(
            {"items": rows, "limit": limit, "offset": offset},
            headers={"Cache-Control": "no-store"},
        )

    except HTTPException as exc:
        record_failure(
            actor,
            "OPERATIONS_LIST_REJECTED",
            "denied" if exc.status_code in (401, 403)
            else "failed",
        )
        raise

    except OperationsSchemaError:
        record_failure(
            actor, "OPERATIONS_SCHEMA_FAILURE", "failed"
        )
        raise HTTPException(503, "Operations unavailable")

def operations_create(
    resource: str,
    req: Request,
    payload: dict,
):
    actor = auth(req, True)

    try:
        # Preserve lock order: database transaction, then session.
        from contextlib import ExitStack

        with db() as connection:
            with ExitStack() as session_guard:
                with write_transaction(connection) as c:
                    session_guard.enter_context(
                        sessions.coordination()
                    )

                    result = create_record(
                        c, req, actor, resource, payload
                    )

        return JSONResponse(
            result,
            status_code=201,
            headers={"Cache-Control": "no-store"},
        )

    except HTTPException as exc:
        record_failure(
            actor,
            "OPERATIONS_CREATE_REJECTED",
            "denied" if exc.status_code in (401, 403)
            else "failed",
        )
        raise

    except sqlite3.IntegrityError:
        record_failure(
            actor, "OPERATIONS_CONSTRAINT_FAILURE", "failed"
        )
        raise HTTPException(
            409, "Operations constraint violation"
        )

    except OperationsSchemaError:
        record_failure(
            actor, "OPERATIONS_SCHEMA_FAILURE", "failed"
        )
        raise HTTPException(503, "Operations unavailable")


def require_operations_policy(req, route, method, actor):
    require_request_binding(
        req,
        route_template=route,
        cookie_name="session",
        method=method,
    )

    policy = resolve_transaction_policy(
        method,
        route,
        CredentialMode.COOKIE,
    )

    expected = (
        Operation.READ if method == "GET"
        else Operation.WRITE
    )

    if (
        policy.access is not AccessLevel.ADMIN
        or policy.operation is not expected
        or not role_is_eligible(policy, actor["role"])
    ):
        raise HTTPException(403, "Access denied")


def make_list_endpoint(resource):
    route = "/api/operations/" + resource

    def endpoint(
        req: Request,
        limit: int = 100,
        offset: int = 0,
    ):
        actor = auth(req, True)

        require_operations_policy(
            req, route, "GET", actor
        )

        return operations_list(
            resource, req, limit, offset
        )

    endpoint.__name__ = "list_" + resource
    return endpoint


def make_create_endpoint(resource):
    route = "/api/operations/" + resource

    async def endpoint(req: Request):
        actor = await run_in_threadpool(
            auth, req, True
        )

        require_operations_policy(
            req, route, "POST", actor
        )

        raw = await read_bounded_json(req)

        try:
            payload = decode_json_object(raw)
        except PayloadValidationError:
            raise HTTPException(
                400, "Invalid operations payload"
            ) from None

        return await run_in_threadpool(
            operations_create,
            resource,
            req,
            payload,
        )

    endpoint.__name__ = "create_" + resource
    return endpoint


OPERATIONS_RESOURCES = ('materials', 'warehouses', 'components', 'stock_movements', 'component_installations', 'personnel', 'leave_types', 'leave_requests', 'leave_ledger')

for resource in OPERATIONS_RESOURCES:
    router.add_api_route(
        "/" + resource,
        make_list_endpoint(resource),
        methods=["GET"],
    )

    router.add_api_route(
        "/" + resource,
        make_create_endpoint(resource),
        methods=["POST"],
        status_code=201,
    )


def make_external_relation_endpoint(resource):
    route = "/api/operations/" + resource

    def endpoint(
        req: Request,
        limit: int = 100,
        offset: int = 0,
    ):
        actor = auth(req, True)

        require_operations_policy(
            req, route, "GET", actor
        )

        try:
            with db() as connection:
                with sessions.coordination():
                    with read_transaction(connection) as c:
                        rows = list_external_relations(
                            c, req, actor, resource,
                            limit=limit, offset=offset,
                        )

            return JSONResponse(
                {
                    "items": rows,
                    "limit": limit,
                    "offset": offset,
                },
                headers={"Cache-Control": "no-store"},
            )

        except OperationsSchemaError:
            raise HTTPException(
                503, "Operations unavailable"
            ) from None

    endpoint.__name__ = "list_" + resource
    return endpoint


for resource in (
    "relation_users",
    "relation_departments",
    "relation_configurations",
):
    router.add_api_route(
        "/" + resource,
        make_external_relation_endpoint(resource),
        methods=["GET"],
    )


# Isolated approval integration candidate.
from backend.operations.approval_http import (
    register_approval_routes,
)

register_approval_routes(
    router,
    require_operations_policy,
)

from backend.operations.maintenance_api import register_maintenance_routes
register_maintenance_routes(router, require_operations_policy)
