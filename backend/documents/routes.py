from backend.permissions.roles import is_limited
import re
import secrets
from pathlib import Path

from fastapi import APIRouter, Request, HTTPException
from fastapi import UploadFile, File, Form
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel

from backend.config import FILES
from backend.database.db import db
from backend.database.transactions import write_transaction
from backend.database.transactions import read_transaction
from backend.audit.logger import log_event
from backend.authentication.auth import auth, authorize_transaction
from backend.documents.validation import (
    validate,
    validate_hierarchy,
    validate_code
)

from backend.permissions.access import (
    filter_records,
    require_record_access
)

router = APIRouter()

class Record(BaseModel):
    code: str
    title: str
    kind: str = "topic"
    platform: str = ""
    part: str = ""
    restricted: int = 0

@router.get('/api/records')
def records(req: Request, q: str = ''):
    from contextlib import closing

    from backend.database.unified_migration_v5 import (
        schema_state,
    )
    from backend.documents.permission_aware_search import (
        validate_query,
    )
    from backend.documents.http_resource_adapters import (
        require_search_context,
    )
    from backend.permissions.api_policy import ResourceGuard
    from backend.permissions.http_policy_enforcement import (
        execute_http_policy,
    )

    u = auth(req)

    with closing(db()) as connection:

        try:
            state = schema_state(connection)
        except Exception:
            raise HTTPException(
                503, "Protected search unavailable"
            ) from None

        if state == "UNIFIED_V5":

            try:
                validate_query(q)
            except (ValueError, TypeError):
                raise HTTPException(
                    400, "Invalid search parameters"
                ) from None

            def operation(c, actor):
                if schema_state(c) != "UNIFIED_V5":
                    raise HTTPException(
                        503, "Protected search unavailable"
                    )

                return unified_v5_record_list(
                    c, actor["user_id"], q
                )

            authorized_rows = execute_http_policy(
                req,
                connection,
                route_template="/api/records",
                cookie_name="session",
                resource_guard=ResourceGuard.SEARCH,
                resource_check=require_search_context,
                operation=operation,
            )

            try:

                from pydantic_core import to_json

            except ImportError:

                return JSONResponse(
                    content=authorized_rows
                )

            return Response(
                content=to_json(authorized_rows),
                media_type="application/json",
            )

        if state not in ("V4", "AUDIT_ONLY_V5"):
            raise HTTPException(
                503, "Protected search unavailable"
            )

        with read_transaction(connection) as c:

            u = authorize_transaction(c, req, u)

            try:
                confirmed_state = schema_state(c)
            except Exception:
                raise HTTPException(
                    503, "Protected search unavailable"
                ) from None

            if confirmed_state != state:
                raise HTTPException(
                    503, "Protected search unavailable"
                )

            rows = list(c.execute(
                'SELECT id,code,title,kind,platform,part,'
                'restricted,filename FROM records ORDER BY code,id'
            ))

            allowed = filter_records(c, u, rows)

            if is_limited(u['role']):
                visible_ids = {r['id'] for r in allowed}
                ancestors = set()

                for r in allowed:
                    parts = r['code'].upper().split('-')

                    for i in range(1, len(parts) + 1):
                        ancestors.add('-'.join(parts[:i]))

                allowed = [
                    r for r in rows
                    if r['id'] in visible_ids
                    or (
                        r['kind'] == 'topic'
                        and not r['filename']
                        and r['code'].upper() in ancestors
                    )
                ]

            query = q.strip().casefold()

            return [
                dict(r) for r in allowed
                if not query or any(
                    query in str(r[field] or '').casefold()
                    for field in ('code', 'title', 'part', 'platform')
                )
            ]


def record_snapshot(c, record_id):
    row = c.execute(
        "SELECT code,title,kind,platform,part,restricted "
        "FROM records WHERE id=?",
        (record_id,)
    ).fetchone()

    return dict(row) if row else None


@router.post('/api/records')
def add(x: Record, req: Request):

    actor = auth(req, True)
    validate(x)

    with db() as connection:
        with write_transaction(connection) as c:

            actor = authorize_transaction(c, req, actor, admin=True)

            validate_hierarchy(c, x.code, x.kind)

            result = c.execute(
                "INSERT INTO records "
                "(code,title,kind,platform,part,restricted) "
                "VALUES(?,?,?,?,?,?)",
                (
                    validate_code(x.code),
                    x.title,
                    x.kind,
                    x.platform,
                    x.part,
                    int(bool(x.restricted))
                )
            )

            record_id = result.lastrowid

            log_event(
                c,
                actor=actor,
                module="documents",
                action=(
                    "TOPIC_CREATED"
                    if x.kind == "topic"
                    else "RECORD_CREATED"
                ),
                target_type="record",
                target_id=record_id,
                new_value=record_snapshot(c, record_id)
            )

    return {}


@router.post('/api/upload')
def upload(
    req: Request,
    file: UploadFile = File(...),
    code: str = Form(...),
    title: str = Form(...),
    kind: str = Form(...),
    platform: str = Form(""),
    part: str = Form(""),
    restricted: int = Form(0)
):

    actor = auth(req, True)

    x = Record(
        code=code,
        title=title,
        kind=kind,
        platform=platform,
        part=part,
        restricted=restricted
    )

    validate(x)

    ext = Path(file.filename or "").suffix.lower()

    if ext not in (
        ".pdf", ".xml", ".docx", ".xlsx",
        ".png", ".jpg", ".jpeg", ".webp", ".txt"
    ):
        raise HTTPException(400, "Unsupported file")

    name = secrets.token_hex(16) + ext
    target = FILES / name
    created = False

    try:

        with target.open("xb") as f:
            created = True
            total = 0

            while True:
                b = file.file.read(1024 * 1024)

                if not b:
                    break

                total += len(b)

                if total > 100 * 1024 * 1024:
                    raise HTTPException(413)

                f.write(b)

        with db() as connection:
            with write_transaction(connection) as c:

                actor = authorize_transaction(c, req, actor, admin=True)

                validate_hierarchy(c, x.code, x.kind)

                result = c.execute(
                    "INSERT INTO records "
                    "(code,title,kind,platform,part,"
                    "restricted,filename,stored) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (
                        validate_code(code),
                        title,
                        kind,
                        platform,
                        part,
                        int(bool(restricted)),
                        Path(file.filename).name,
                        name
                    )
                )

                record_id = result.lastrowid

                log_event(
                    c,
                    actor=actor,
                    module="documents",
                    action="FILE_UPLOADED",
                    target_type="record",
                    target_id=record_id,
                    new_value=record_snapshot(c, record_id),
                    details="File uploaded successfully"
                )

    except Exception:
        if created:
            target.unlink(missing_ok=True)
        raise

    return {}


@router.get('/api/file/{id}')
def getfile(id: int, req: Request):

    actor = auth(req)
    error = None
    target = None
    filename = None

    with db() as connection:
        with write_transaction(connection) as c:

            actor = authorize_transaction(c, req, actor)

            r = c.execute(
                "SELECT * FROM records WHERE id=?",
                (id,)
            ).fetchone()

            if not r or not r["stored"]:

                error = HTTPException(
                    404, "File not found"
                )

                log_event(
                    c,
                    actor=actor,
                    module="documents",
                    action="FILE_NOT_FOUND",
                    target_type="record",
                    target_id=id,
                    result="failed"
                )

            else:

                try:
                    require_record_access(c, actor, r)

                except HTTPException as exc:

                    error = exc

                    log_event(
                        c,
                        actor=actor,
                        module="documents",
                        action="FILE_ACCESS_DENIED",
                        target_type="record",
                        target_id=id,
                        result="denied"
                    )

                if error is None:

                    root = FILES.resolve()
                    target = (root / r["stored"]).resolve()

                    if (
                        target.parent != root
                        or not target.is_file()
                    ):

                        error = HTTPException(
                            404, "File not found"
                        )

                        log_event(
                            c,
                            actor=actor,
                            module="documents",
                            action="FILE_NOT_FOUND",
                            target_type="record",
                            target_id=id,
                            result="failed"
                        )

                    else:

                        filename = r["filename"]

                        log_event(
                            c,
                            actor=actor,
                            module="documents",
                            action="FILE_ACCESSED",
                            target_type="record",
                            target_id=id,
                            details="File access authorized"
                        )

    # Raise only after the audit transaction commits.
    if error is not None:
        raise error

    ext = target.suffix.lower()

    inline = ext in (
        ".pdf", ".png", ".jpg", ".jpeg", ".webp"
    )

    return FileResponse(
        target,
        filename=filename,
        content_disposition_type=(
            "inline" if inline else "attachment"
        ),
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store"
        }
    )


@router.delete('/api/records/{id}')
def delete(id: int, req: Request):

    actor = auth(req, True)

    with db() as connection:
        with write_transaction(connection) as c:

            actor = authorize_transaction(c, req, actor, admin=True)

            record = record_snapshot(c, id)

            if not record:
                raise HTTPException(404, "Record not found")

            if record["kind"] == "topic":

                dependent = c.execute(
                    "SELECT id FROM records WHERE id != ? AND "
                    "(UPPER(code)=? OR UPPER(code) LIKE ?)",
                    (
                        id,
                        record["code"].upper(),
                        record["code"].upper() + "-%"
                    )
                ).fetchone()

                if dependent:
                    raise HTTPException(
                        409,
                        "Topic contains dependent records"
                    )

            c.execute(
                "DELETE FROM records WHERE id=?",
                (id,)
            )

            log_event(
                c,
                actor=actor,
                module="documents",
                action="RECORD_DELETED",
                target_type="record",
                target_id=id,
                old_value=record
            )

    return {}



def unified_v5_record_list(connection, user_id, query):
    from backend.documents.atomic_search_navigation import (
        atomic_search_with_navigation,
    )
    from backend.documents.permission_aware_search import (
        validate_query,
    )
    from backend.documents.permission_aware_search import (
        SearchItem,
    )
    from datetime import datetime, timezone

    try:
        validate_query(query)
    except (ValueError, TypeError):
        raise HTTPException(
            400, "Invalid search parameters"
        ) from None

    snapshot = atomic_search_with_navigation(
        connection,
        user_id,
        query,
        offset=0,
        limit=100,
        now=datetime.now(timezone.utc),
        _full_list=True,
        _navigation_delta=True,
    )

    page = snapshot.search

    if (
        page.offset != 0
        or page.has_more
        or page.total != len(page.items)
    ):
        raise HTTPException(
            503, "Protected search unavailable"
        )

    result = []
    seen = set()
    required_codes = set()
    previous_key = None
    ordered = True

    for item in page.items:

        # Read the immutable SearchItem fields once.
        # Keep the exact HTTP adapter validation boundary.

        if type(item) is not SearchItem:

            raise HTTPException(
                503, "Protected search unavailable"
            )

        record_id = item.record_id
        code = item.code
        title = item.title
        item_kind = item.kind
        platform = item.platform
        part = item.part
        restricted = item.restricted
        filename = item.filename

        if (
            type(record_id) is not int
            or type(code) is not str
            or type(title) is not str
            or type(item_kind) is not str
            or (
                platform is not None
                and type(platform) is not str
            )
            or (
                part is not None
                and type(part) is not str
            )
            or (
                restricted is not None
                and (
                    type(restricted) is not int
                    or restricted not in (0, 1)
                )
            )
            or (
                filename is not None
                and type(filename) is not str
            )
        ):

            raise HTTPException(
                503, "Protected search unavailable"
            )

        key = (code, record_id)

        if previous_key is not None and previous_key > key:
            ordered = False

        previous_key = key

        row = {
            "code": code,
            "title": title,
            "kind": item_kind,
            "platform": platform,
            "part": part,
            "restricted": restricted,
            "filename": filename,
            "id": record_id,
            "visibility": "FULL_ACCESS",
        }

        if record_id in seen:
            raise HTTPException(
                503, "Protected search unavailable"
            )

        seen.add(record_id)

        result.append(row)

    if any(
        item.record_id not in seen
        for item in snapshot.navigation
    ):

        for row in result:

            code = row["code"]

            if "-" not in code:
                required_codes.add(code)
                continue

            parts = code.split("-")

            required_codes.update(
                "-".join(parts[:index])
                for index in range(1, len(parts) + 1)
            )

    for item in snapshot.navigation:

        if item.record_id in seen:
            continue

        if item.code not in required_codes:
            continue

        if item.visibility not in (
            "FULL_ACCESS", "NAVIGATION_ONLY"
        ):
            raise HTTPException(
                503, "Protected search unavailable"
            )

        ordered = False
        result.append({
            "id": item.record_id,
            "code": item.code,
            "title": item.code,
            "kind": "topic",
            "platform": None,
            "part": None,
            "restricted": None,
            "filename": None,
            "visibility": "NAVIGATION_ONLY",
        })

        seen.add(item.record_id)

    # Exact ordering is verified while producing the rows.
    # Navigation insertions or unordered adapters retain the old sort.
    if ordered:
        return result
    return sorted(
        result,
        key=lambda row: (row["code"], row["id"]),
    )

