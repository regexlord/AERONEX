"""Transaction-bound administrator maintenance workflow."""
from contextlib import ExitStack
from datetime import date
import uuid
from fastapi import HTTPException, Request
from starlette.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from backend.authentication.auth import auth, sessions, authorize_transaction
from backend.database.db import db
from backend.database.provider import sqlite3
from backend.database.transactions import read_transaction, write_transaction
from backend.database.unified_migration_v5 import schema_state
from backend.database.operations_schema_v5 import verify_operations_schema, OperationsSchemaError
from backend.database.maintenance_schema_v5 import verify_maintenance_schema, MaintenanceSchemaError
from backend.permissions.http_permission_payload import read_bounded_json
from backend.permissions.strict_permission_payload import decode_json_object, PayloadValidationError
from backend.s1000d.configuration import get_configuration, ConfigurationError, create_configuration_in_transaction
from backend.s1000d.applicability import ApplicabilityError
from backend.audit.logger import log_event
from backend.operations.maintenance_matching import normalize_order_code, relative_filename, match_key

FIELDS = {
    "maintenance_configurations": ("aircraft_key", "properties"),
    "maintenance_plans": ("configuration_id", "title", "due_date"),
    "work_orders": ("plan_id", "component_id", "code", "classification", "title"),
    "work_order_documents": ("work_order_id", "record_id"),
    "work_order_completions": ("work_order_id",),
    "directory_scan": ("files",),
}
READ_SQL = {
    "maintenance_plans": "SELECT p.*, c.aircraft_key, c.version AS configuration_version FROM ax_maintenance_plans p JOIN ax_aircraft_configurations c ON c.id=p.configuration_id ORDER BY p.due_date,p.id LIMIT ? OFFSET ?",
    "work_orders": """SELECT w.*, p.configuration_id, p.due_date, c.serial_number, m.part_number,
         CASE WHEN x.id IS NULL THEN 'OPEN' ELSE 'COMPLETED' END AS status
         FROM ax_work_orders w JOIN ax_maintenance_plans p ON p.id=w.plan_id
         JOIN ax_components c ON c.id=w.component_id JOIN ax_materials m ON m.id=c.material_id
         LEFT JOIN ax_work_order_completions x ON x.work_order_id=w.id
         ORDER BY w.code,w.id LIMIT ? OFFSET ?""",
    "work_order_documents": """SELECT d.*, w.code AS work_order_code,
        r.code AS document_code, r.title AS document_title,
        CASE WHEN r.id IS NULL THEN 'UNAVAILABLE' ELSE 'LINKED' END AS status
        FROM ax_work_order_documents d JOIN ax_work_orders w ON w.id=d.work_order_id
        LEFT JOIN records r ON r.id=d.record_id
        ORDER BY d.created_at,d.id LIMIT ? OFFSET ?""",
}
ROUTE_KEYS = tuple(("GET", "/api/operations/"+r) for r in READ_SQL) + tuple(("POST", "/api/operations/"+r) for r in FIELDS)

def reject(status, detail):
    raise HTTPException(status, detail)

def _text(value, maxlen):
    if type(value) is not str or not value or value != value.strip() or len(value) > maxlen or any(ord(x)<32 or ord(x)==127 for x in value):
        reject(422, "Invalid maintenance field")
    return value

def validate(resource, payload):
    if type(payload) is not dict or set(payload) != set(FIELDS[resource]):
        reject(422, "Unexpected or missing maintenance fields")
    if resource == "maintenance_configurations":
        key = _text(payload["aircraft_key"],128)
        entries = payload["properties"]
        if type(entries) is not list or len(entries)>100:
            reject(422,"Invalid configuration properties")
        properties = {}
        for entry in entries:
            if type(entry) is not list or len(entry)!=3 or type(entry[2]) is not list:
                reject(422,"Invalid configuration property")
            property_key = (_text(entry[0],32), _text(entry[1],128))
            if property_key in properties:
                reject(422,"Duplicate configuration property")
            properties[property_key] = [_text(item,128) for item in entry[2]]
        return {"aircraft_key":key,"properties":properties}
    if resource == "directory_scan":
        files = payload["files"]
        if type(files) is not list or not 1 <= len(files) <= 20:
            reject(422, "Select 1 to 20 filenames per batch")
        try:
            for name in files:
                relative_filename(name)
            if len(set(files)) != len(files):
                raise ValueError("Duplicate filename")
        except ValueError:
            reject(422, "Invalid relative filename")
        return {"files": files}
    values = {}
    for key in FIELDS[resource]:
        value = payload[key]
        if key == "record_id":
            if type(value) is not int or not 1 <= value <= 9223372036854775807:
                reject(422, "Invalid record identity")
        else:
            value = _text(value, {"title":256,"classification":128,"code":64,"due_date":10}.get(key,128))
        values[key] = value
    try:
        if "code" in values:
            values["code"] = normalize_order_code(values["code"])
        if "due_date" in values and date.fromisoformat(values["due_date"]).isoformat() != values["due_date"]:
            raise ValueError("date")
    except ValueError:
        reject(422, "Invalid maintenance code or date")
    return values

def _order(c, identity):
    row = c.execute("SELECT id,code FROM ax_work_orders WHERE id=?", (identity,)).fetchone()
    if row is None:
        reject(409,"Work order unavailable")
    if c.execute("SELECT 1 FROM ax_work_order_completions WHERE work_order_id=?", (identity,)).fetchone():
        reject(409,"Work order already completed")
    return row

def _scan(c, current, names):
    matches = []
    for name in names:
        path = relative_filename(name)
        key = match_key(name)
        row = c.execute("""SELECT w.id,w.code FROM ax_work_orders w
            WHERE w.code=? AND NOT EXISTS(SELECT 1 FROM ax_work_order_completions x WHERE x.work_order_id=w.id)""", (key,)).fetchone() if key else None
        if row is None:
            matches.append({"filename":name,"status":"UNMATCHED","work_order_id":None,"record_id":None})
            continue
        documents = c.execute("""SELECT id FROM records WHERE kind='document'
            AND filename=? COLLATE NOCASE AND stored IS NOT NULL AND stored!='' LIMIT 2""", (path.name,)).fetchall()
        matches.append({"filename":name,"status":"MATCHED" if len(documents)==1 else "ORDER_ONLY" if not documents else "AMBIGUOUS_DOCUMENT",
                        "work_order_id":row[0],"work_order_code":row[1],"record_id":documents[0][0] if len(documents)==1 else None})
    log_event(c, actor=current, module="documents", action="NETWORK_SCAN_COMPLETED",
              details="Selected directory filename metadata matched")
    return {"items":matches}

def _write(c,current,resource,values):
    if resource == "maintenance_configurations":
        try:
            result = create_configuration_in_transaction(c,values["aircraft_key"],values["properties"])
        except (ConfigurationError, ApplicabilityError, ValueError):
            reject(422,"Invalid configuration properties")
        log_event(c,actor=current,module="aircraft",action="CONFIGURATION_UPDATED",target_type="configuration",target_id=result["id"],details="Configuration version created")
        return result
    if resource == "directory_scan":
        return _scan(c,current,values["files"])
    if resource == "maintenance_plans":
        try:
            configuration = get_configuration(c, values["configuration_id"])
        except (ConfigurationError, ApplicabilityError, ValueError):
            reject(409,"Configuration unavailable")
        if configuration is None:
            reject(409,"Configuration unavailable")
        action = "MAINTENANCE_PLANNED"
    elif resource == "work_orders":
        action = "WORK_ORDER_CREATED"
    elif resource == "work_order_documents":
        _order(c,values["work_order_id"])
        row = c.execute("SELECT id FROM records WHERE id=? AND kind='document' AND filename IS NOT NULL AND filename!='' AND stored IS NOT NULL AND stored!=''", (values["record_id"],)).fetchone()
        if row is None:
            reject(409,"Document unavailable")
        action = "DOCUMENT_MATCHED"
    else:
        _order(c,values["work_order_id"])
        action = "WORK_ORDER_COMPLETED"
    identity = uuid.uuid4().hex
    values = dict(values, id=identity, actor_id=current["user_id"])
    # All identifiers are fixed server-side constants, never supplied by request.
    table = "ax_" + resource
    columns = tuple(values)
    c.execute("INSERT INTO main."+table+"("+",".join(columns)+") VALUES ("+",".join("?" for _ in columns)+")",
              tuple(values[key] for key in columns))
    log_event(c, actor=current,module="documents" if resource=="work_order_documents" else "maintenance",
              action=action,target_type=resource,target_id=identity,details="Maintenance workflow record created")
    return dict(c.execute("SELECT * FROM main."+table+" WHERE id=?", (identity,)).fetchone())

def _execute(resource, req, actor, payload=None, limit=100, offset=0):
    try:
        with db() as connection:
            if payload is None:
                with sessions.coordination():
                    with read_transaction(connection) as c:
                        authorize_transaction(c,req,actor,admin=True)
                        if schema_state(c) != "UNIFIED_V5":
                            reject(503,"Unified schema unavailable")
                        verify_maintenance_schema(c)
                        verify_operations_schema(c)
                        if not 1 <= limit <= 500 or not 0 <= offset <= 1000000:
                            reject(422,"Invalid page")
                        result = {"items":[dict(row) for row in c.execute(READ_SQL[resource],(limit,offset))],"limit":limit,"offset":offset}
            else:
                with ExitStack() as lock:
                    with write_transaction(connection) as c:
                        lock.enter_context(sessions.coordination())
                        current=authorize_transaction(c,req,actor,admin=True)
                        if schema_state(c) != "UNIFIED_V5":
                            reject(503,"Unified schema unavailable")
                        verify_maintenance_schema(c)
                        verify_operations_schema(c)
                        result=_write(c,current,resource,validate(resource,payload))
        return JSONResponse(result,status_code=200 if payload is None or resource=="directory_scan" else 201,headers={"Cache-Control":"no-store"})
    except sqlite3.IntegrityError:
        reject(409,"Maintenance constraint violation")
    except (MaintenanceSchemaError, OperationsSchemaError):
        reject(503,"Maintenance schema unavailable")

def register_maintenance_routes(router,require_policy):
    def make_read(resource):
        def endpoint(req:Request,limit:int=100,offset:int=0):
            actor=auth(req,True)
            require_policy(req,"/api/operations/"+resource,"GET",actor)
            return _execute(resource,req,actor,limit=limit,offset=offset)
        endpoint.__name__="read_"+resource
        return endpoint
    def make_write(resource):
        async def endpoint(req:Request):
            actor=await run_in_threadpool(auth,req,True)
            require_policy(req,"/api/operations/"+resource,"POST",actor)
            raw=await read_bounded_json(req)
            try:
                payload=decode_json_object(raw)
            except PayloadValidationError:
                reject(400,"Invalid maintenance payload")
            return await run_in_threadpool(_execute,resource,req,actor,payload)
        endpoint.__name__="write_"+resource
        return endpoint
    for resource in READ_SQL:
        router.add_api_route("/"+resource,make_read(resource),methods=["GET"])
    for resource in FIELDS:
        router.add_api_route("/"+resource,make_write(resource),methods=["POST"],status_code=200 if resource=="directory_scan" else 201)
