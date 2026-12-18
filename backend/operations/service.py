
from __future__ import annotations

import uuid
from backend.s1000d.configuration import (
    ConfigurationError,
    get_configuration,
)
from backend.permissions.department_repository import (
    get_department,
    DepartmentPersistenceError,
)
from datetime import date
from types import MappingProxyType

from fastapi import HTTPException
from backend.authentication.auth import authorize_transaction
from backend.permissions.roles import is_admin
from backend.audit.logger import log_event
from backend.database.unified_migration_v5 import schema_state
from backend.database.operations_schema_v5 import (
    verify_operations_schema,
)

# Static allowlist: no client-controlled SQL identifiers.
RESOURCES = MappingProxyType({
    "materials": (
        "ax_materials",
        ("part_number", "name", "unit"),
    ),
    "warehouses": (
        "ax_warehouses",
        ("code", "name"),
    ),
    "components": (
        "ax_components",
        ("material_id", "serial_number"),
    ),
    "stock_movements": (
        "ax_stock_movements",
        ("material_id", "warehouse_id",
         "quantity_delta", "reason"),
    ),
    "component_installations": (
        "ax_component_installations",
        ("component_id", "configuration_id", "event_type"),
    ),
    "personnel": (
        "ax_personnel",
        ("employee_number", "user_id", "department_id",
         "full_name", "job_title"),
    ),
    "leave_types": (
        "ax_leave_types",
        ("code", "name"),
    ),
    "leave_requests": (
        "ax_leave_requests",
        ("personnel_id", "leave_type_id",
         "start_date", "end_date", "requested_minutes"),
    ),
    "leave_ledger": (
        "ax_leave_ledger",
        ("personnel_id", "leave_type_id",
         "minutes_delta", "reason"),
    ),
})

LIMITS = MappingProxyType({
    "part_number": 128,
    "name": 256,
    "unit": 32,
    "code": 64,
    "serial_number": 128,
    "employee_number": 64,
    "full_name": 256,
    "job_title": 256,
    "reason": 1000,
})

INTEGER_LIMITS = MappingProxyType({
    "quantity_delta": (-1000000000, 1000000000),
    "requested_minutes": (1, 525600),
    "minutes_delta": (1, 525600),
})

def fail(status, message):
    raise HTTPException(status_code=status, detail=message)

def resource_contract(resource):
    if type(resource) is not str or resource not in RESOURCES:
        fail(404, "Unknown operations resource")
    return RESOURCES[resource]

def validate_payload(resource, payload):
    _, fields = resource_contract(resource)

    if type(payload) is not dict:
        fail(422, "Invalid operations payload")

    if set(payload) != set(fields):
        fail(422, "Unexpected or missing fields")

    clean = {}

    for key in fields:
        value = payload[key]

        if key in INTEGER_LIMITS:
            low, high = INTEGER_LIMITS[key]

            if type(value) is not int or not low <= value <= high:
                fail(422, "Invalid numeric value")

            if value == 0:
                fail(422, "Zero movement is not allowed")

            clean[key] = value
            continue

        if key == "user_id" and value is None:
            clean[key] = None
            continue

        if type(value) is not str:
            fail(422, "Invalid text value")

        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            fail(422, "Invalid control character")

        value = value.strip()

        maximum = LIMITS.get(key, 128)

        if resource == "leave_types" and key == "name":
            maximum = 128

        if len(value) > maximum:
            fail(422, "Text exceeds allowed length")

        if not value and key != "job_title":
            fail(422, "Required value missing")

        if key in ("start_date", "end_date"):
            try:
                parsed = date.fromisoformat(value)
            except ValueError:
                fail(422, "Invalid date")

            if parsed.isoformat() != value:
                fail(422, "Invalid date format")

        if key == "event_type" and value not in ("INSTALL", "REMOVE"):
            fail(422, "Invalid installation event")

        clean[key] = value

    if resource == "leave_requests":
        if clean["end_date"] < clean["start_date"]:
            fail(422, "Invalid date range")

    return clean

def authorize_operations(connection, req, actor):
    if not connection.in_transaction:
        raise RuntimeError("Active transaction required")

    current = authorize_transaction(
        connection, req, actor, admin=True
    )

    if not is_admin(current["role"]):
        fail(403, "Operations access denied")

    if schema_state(connection) != "UNIFIED_V5":
        fail(503, "Operations schema unavailable")

    verify_operations_schema(connection)

    return current

def list_records(connection, req, actor, resource,
                 limit=100, offset=0):

    table, _ = resource_contract(resource)

    authorize_operations(connection, req, actor)

    if type(limit) is not int or not 1 <= limit <= 500:
        fail(422, "Invalid page size")

    if type(offset) is not int or not 0 <= offset <= 1000000:
        fail(422, "Invalid page offset")

    return [
        dict(row)
        for row in connection.execute(
            f"SELECT * FROM main.{table} "
            "ORDER BY id LIMIT ? OFFSET ?",
            (limit, offset)
        )
    ]

def create_record(connection, req, actor, resource, payload):

    table, _ = resource_contract(resource)

    current = authorize_operations(connection, req, actor)
    values = validate_payload(resource, payload)
    validate_external_references(connection, resource, values)

    identity = uuid.uuid4().hex
    values["id"] = identity

    if resource in ("materials", "leave_requests"):
        values["created_by"] = current["user_id"]

    if resource in (
        "stock_movements",
        "component_installations",
        "leave_ledger",
    ):
        values["actor_id"] = current["user_id"]

    # Leave ledger accepts positive allocations only.
    # Approval-related debits are not exposed in this stage.
    if resource == "leave_ledger":
        values["request_id"] = None

    if resource == "component_installations":
        values["event_sequence"] = connection.execute(
            "SELECT COALESCE(MAX(event_sequence),0)+1 "
            "FROM main.ax_component_installations"
        ).fetchone()[0]

    columns = tuple(values)
    placeholders = ",".join("?" for _ in columns)

    connection.execute("SAVEPOINT ax_operations_service")

    try:
        connection.execute(
            f"INSERT INTO main.{table} "
            f"({','.join(columns)}) VALUES ({placeholders})",
            tuple(values[column] for column in columns)
        )

        row = connection.execute(
            f"SELECT * FROM main.{table} WHERE id=?",
            (identity,)
        ).fetchone()

        if row is None:
            raise RuntimeError("Created record unavailable")

        result = dict(row)

        # Avoid copying sensitive personnel data into audit details.
        log_event(
            connection,
            actor=current,
            module="operations",
            action="OPERATIONS_CREATE",
            target_type=resource,
            target_id=identity,
            details="Operations record created",
        )

        connection.execute("RELEASE ax_operations_service")

        return result

    except BaseException:
        connection.execute(
            "ROLLBACK TO ax_operations_service"
        )
        connection.execute(
            "RELEASE ax_operations_service"
        )
        raise


def list_external_relations(
    connection, req, actor, resource,
    limit=100, offset=0
):
    authorize_operations(connection, req, actor)

    if type(limit) is not int or not 1 <= limit <= 500:
        fail(422, "Invalid page size")

    if type(offset) is not int or not 0 <= offset <= 1000000:
        fail(422, "Invalid page offset")

    if resource == "relation_users":
        rows = connection.execute(
            "SELECT u.user_id AS id,u.name,u.full_name,"
            "u.department_id,1 AS active "
            "FROM main.users AS u "
            "WHERE u.digest!='!disabled' "
            "AND u.role IN ('01','02','03') "
            "AND NOT EXISTS ("
            "SELECT 1 FROM main.ax_personnel AS p "
            "WHERE p.user_id=u.user_id) "
            "ORDER BY u.user_id LIMIT ? OFFSET ?",
            (limit, offset)
        )
        return [dict(row) for row in rows]

    if resource == "relation_departments":
        rows = connection.execute(
            "SELECT department_id FROM main.departments "
            "WHERE is_active=1 "
            "ORDER BY department_id LIMIT ? OFFSET ?",
            (limit, offset)
        ).fetchall()

        result = []

        try:
            for row in rows:
                department = get_department(
                    connection, row[0]
                )

                if department is None or not department.is_active:
                    fail(503, "Relation unavailable")

                result.append({
                    "id": department.department_id,
                    "name": department.name,
                    "active": 1,
                })

        except (DepartmentPersistenceError, ValueError):
            fail(503, "Relation unavailable")

        return result

    if resource == "relation_configurations":
        rows = connection.execute(
            "SELECT id FROM main.ax_aircraft_configurations "
            "ORDER BY id LIMIT ? OFFSET ?",
            (limit, offset)
        ).fetchall()

        result = []

        try:
            for row in rows:
                configuration = get_configuration(
                    connection, row[0]
                )

                result.append({
                    "id": configuration["id"],
                    "aircraft_key": configuration["aircraft_key"],
                    "version": configuration["version"],
                    "active": 1,
                })

        except ConfigurationError:
            fail(503, "Relation unavailable")

        return result

    fail(404, "Unknown relation resource")


def validate_external_references(connection, resource, values):

    if resource == "personnel":
        department_id = values["department_id"]

        try:
            department = get_department(
                connection, department_id
            )
        except ValueError:
            fail(409, "Department unavailable")
        except DepartmentPersistenceError:
            fail(503, "Department unavailable")

        if department is None or not department.is_active:
            fail(409, "Department unavailable")

        user_id = values["user_id"]

        if user_id is not None:
            user = connection.execute(
                "SELECT department_id FROM main.users "
                "WHERE user_id=? AND digest!='!disabled' "
                "AND role IN ('01','02','03')",
                (user_id,)
            ).fetchone()

            if user is None:
                fail(409, "Account unavailable")

            if user[0] != department_id:
                fail(409, "Account department mismatch")

    if resource == "component_installations":
        try:
            get_configuration(
                connection, values["configuration_id"]
            )
        except ConfigurationError:
            fail(409, "Configuration unavailable")
