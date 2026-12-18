
from datetime import date, timedelta
from typing import Optional

from fastapi import APIRouter, Request, Query, HTTPException

from backend.database.db import db
from backend.database.transactions import read_transaction
from backend.authentication.auth import auth, authorize_transaction

router = APIRouter()

VALID_MODULES = {
    "authentication",
    "users",
    "permissions",
    "documents"
}

VALID_RESULTS = {
    "success",
    "failed",
    "denied"
}


@router.get("/api/audit/stats")
def audit_stats(req: Request):

    actor = auth(req, True)

    with db() as connection:
        with read_transaction(connection) as c:

            actor = authorize_transaction(c, req, actor, admin=True)
            total = c.execute(
                "SELECT COUNT(*) FROM audit_logs"
            ).fetchone()[0]

            modules = {
                r["module"]: r["count"]
                for r in c.execute(
                    "SELECT module, COUNT(*) AS count "
                    "FROM audit_logs GROUP BY module"
                )
            }

            results = {
                r["result"]: r["count"]
                for r in c.execute(
                    "SELECT result, COUNT(*) AS count "
                    "FROM audit_logs GROUP BY result"
                )
            }

            return {
                "total": total,
                "modules": modules,
                "results": results
            }


@router.get("/api/audit/logs")
def audit_logs(
    req: Request,
    q: str = Query("", max_length=200),
    module: str = "",
    result: str = "",
    username: str = Query("", max_length=100),
    date_from: Optional[date] = None,
    date_to: Optional[date] = None,
    page: int = Query(1, ge=1, le=1000000),
    limit: int = Query(50, ge=1, le=200)
):

    actor = auth(req, True)

    conditions = []
    params = []

    if module:
        if module not in VALID_MODULES:
            raise HTTPException(400, "Invalid module")

        conditions.append("module=?")
        params.append(module)

    if result:
        if result not in VALID_RESULTS:
            raise HTTPException(400, "Invalid result")

        conditions.append("result=?")
        params.append(result)

    if username.strip():
        conditions.append("LOWER(username)=LOWER(?)")
        params.append(username.strip())

    if date_from and date_to and date_from > date_to:
        raise HTTPException(400, "Invalid date range")

    if date_from:
        conditions.append("timestamp>=?")
        params.append(date_from.isoformat())

    if date_to:
        if date_to == date.max:
            raise HTTPException(400, "Invalid end date")

        conditions.append("timestamp<?")
        params.append(
            (date_to + timedelta(days=1)).isoformat()
        )

    if q.strip():

        fields = (
            "username",
            "action",
            "target_id",
            "target_type",
            "details",
            "old_value",
            "new_value",
            "event_id"
        )

        conditions.append(
            "(" + " OR ".join(
                "INSTR(LOWER(COALESCE(" + field +
                ", '')), LOWER(?)) > 0"
                for field in fields
            ) + ")"
        )

        params.extend([q.strip()] * len(fields))

    where = (
        " WHERE " + " AND ".join(conditions)
        if conditions else ""
    )

    with db() as connection:
        with read_transaction(connection) as c:

            actor = authorize_transaction(c, req, actor, admin=True)
            total = c.execute(
                "SELECT COUNT(*) FROM audit_logs" + where,
                params
            ).fetchone()[0]

            rows = c.execute(
                "SELECT event_id, timestamp, user_id, "
                "username, role, module, action, "
                "target_type, target_id, old_value, "
                "new_value, result, details "
                "FROM audit_logs" + where +
                " ORDER BY timestamp DESC, rowid DESC "
                "LIMIT ? OFFSET ?",
                params + [limit, (page - 1) * limit]
            ).fetchall()

            return {
                "items": [dict(r) for r in rows],
                "total": total,
                "page": page,
                "limit": limit,
                "pages": (total + limit - 1) // limit
            }


# AERONEX 11.7 - Audit integrity and export foundation.

import csv as _ax_csv
import io as _ax_io

from fastapi import HTTPException as _AxHTTPException
from fastapi import Request as _AxRequest
from fastapi.responses import JSONResponse as _AxJSONResponse
from fastapi.responses import Response as _AxResponse

from backend.database.audit_integration_v5 import (
    verify_v5 as _ax_verify_v5,
)

from backend.permissions.api_policy import (
    get_api_policy as _ax_get_policy,
)

_AX_EXPORT_LIMIT = 10000

_AX_AUDIT_COLUMNS = (
    "event_id",
    "timestamp",
    "user_id",
    "username",
    "role",
    "module",
    "action",
    "target_type",
    "target_id",
    "old_value",
    "new_value",
    "result",
    "details",
)


def _ax_csv_cell(value):

    if value is None:
        return ""

    value = str(value)

    # Prevent spreadsheet formula execution.
    if (
        value.startswith(("\t", "\r", "\n"))
        or value.lstrip().startswith(
            ("=", "+", "-", "@")
        )
    ):
        return "'" + value

    return value


def _ax_audit_policy(template):

    policy = _ax_get_policy("GET", template)

    return policy


@router.get('/api/audit/integrity')
def audit_integrity_v5(req: _AxRequest):

    _ax_audit_policy("/api/audit/integrity")

    actor = auth(req, True)

    try:

        with db() as connection:

            with read_transaction(connection) as c:

                actor = authorize_transaction(
                    c, req, actor, admin=True
                )

                count, head = _ax_verify_v5(c)

                return _AxJSONResponse(
                    {
                        "status": "verified",
                        "schema_version": 5,
                        "event_count": count,
                        "chain_head": head,
                    },
                    headers={
                        "Cache-Control": "no-store",
                        "X-Content-Type-Options": "nosniff",
                    }
                )

    except _AxHTTPException:
        raise

    except Exception:
        raise _AxHTTPException(
            status_code=503,
            detail="Audit integrity unavailable"
        ) from None


@router.get('/api/audit/export')
def audit_export_v5(
    req: _AxRequest,
    format: str = "json"
):

    _ax_audit_policy("/api/audit/export")

    actor = auth(req, True)

    if format not in ("json", "csv"):
        raise _AxHTTPException(
            status_code=400,
            detail="Unsupported export format"
        )

    try:

        with db() as connection:

            with read_transaction(connection) as c:

                actor = authorize_transaction(
                    c, req, actor, admin=True
                )

                count, head = _ax_verify_v5(c)

                if count > _AX_EXPORT_LIMIT:

                    raise _AxHTTPException(
                        status_code=413,
                        detail="Audit export limit exceeded"
                    )

                rows = c.execute(
                    "SELECT "
                    + ",".join(_AX_AUDIT_COLUMNS)
                    + " FROM main.audit_logs "
                    "ORDER BY rowid ASC LIMIT ?",
                    (_AX_EXPORT_LIMIT + 1,)
                ).fetchall()

                if len(rows) != count:
                    raise RuntimeError(
                        "Audit export count mismatch"
                    )

                items = [
                    dict(zip(_AX_AUDIT_COLUMNS, row))
                    for row in rows
                ]

                headers = {
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Disposition":
                        "attachment; filename=aeronex-audit."
                        + format,
                }

                if format == "json":

                    return _AxJSONResponse(
                        {
                            "schema_version": 5,
                            "event_count": count,
                            "chain_head": head,
                            "items": items,
                        },
                        headers=headers
                    )

                stream = _ax_io.StringIO(newline="")

                writer = _ax_csv.writer(
                    stream,
                    quoting=_ax_csv.QUOTE_ALL
                )

                writer.writerow(_AX_AUDIT_COLUMNS)

                for item in items:

                    writer.writerow([
                        _ax_csv_cell(item[column])
                        for column in _AX_AUDIT_COLUMNS
                    ])

                return _AxResponse(
                    content=stream.getvalue(),
                    media_type="text/csv",
                    headers=headers
                )

    except _AxHTTPException:
        raise

    except Exception:
        raise _AxHTTPException(
            status_code=503,
            detail="Audit export unavailable"
        ) from None
