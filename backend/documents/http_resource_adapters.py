"""Candidate transaction-bound document HTTP adapters.

No production router registration or physical file operations.
"""

from dataclasses import asdict

from fastapi import HTTPException

from backend.permissions.api_policy import ResourceGuard

from backend.permissions.http_policy_enforcement import (
    execute_http_policy,
)

from backend.permissions.batch_authorization_v9 import (
    require_context,
)

from backend.permissions.department_repository import (
    require_admin_identity,
)

from backend.documents.atomic_search_navigation import (
    atomic_search_with_navigation,
)

from backend.documents.permission_aware_search import (
    validate_query,
    validate_kind,
    validate_pagination,
)

from backend.documents.audited_creation import (
    create_audited_record,
)

DOCUMENT_ADAPTER_VERSION = "1.0.0"


def require_search_context(connection, actor):
    require_context(connection)
    return True


def require_record_write_context(connection, actor):
    require_context(connection)
    require_admin_identity(connection, actor["user_id"])
    return True


def search_http_records(
    request,
    connection,
    *,
    cookie_name,
    query="",
    kind=None,
    offset=0,
    limit=50,
):
    try:
        validate_query(query)
        validate_kind(kind)
        validate_pagination(offset, limit)
    except (ValueError, TypeError):
        raise HTTPException(400, "Invalid search parameters") from None

    def operation(c, actor):
        result = atomic_search_with_navigation(
            c,
            actor["user_id"],
            query,
            kind=kind,
            offset=offset,
            limit=limit,
        )
        return asdict(result)

    return execute_http_policy(
        request,
        connection,
        route_template="/api/records",
        cookie_name=cookie_name,
        resource_guard=ResourceGuard.SEARCH,
        resource_check=require_search_context,
        operation=operation,
    )


def create_http_record(
    request,
    connection,
    *,
    cookie_name,
    code,
    title,
    kind="topic",
    platform="",
    part="",
    restricted=0,
):
    def operation(c, actor):
        record_id = create_audited_record(
            c,
            actor["user_id"],
            code=code,
            title=title,
            kind=kind,
            platform=platform,
            part=part,
            restricted=restricted,
        )
        return {"record_id": record_id}

    return execute_http_policy(
        request,
        connection,
        route_template="/api/records",
        cookie_name=cookie_name,
        resource_guard=ResourceGuard.RECORD_WRITE,
        resource_check=require_record_write_context,
        operation=operation,
    )
