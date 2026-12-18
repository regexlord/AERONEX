
from __future__ import annotations

SCHEMA_VERSION = "1.0.0"

class OperationsSchemaError(RuntimeError):
    pass

TABLES = {
    "ax_materials": '''
        CREATE TABLE main.ax_materials (
            id TEXT PRIMARY KEY NOT NULL,
            part_number TEXT NOT NULL COLLATE NOCASE UNIQUE
                CHECK(length(trim(part_number)) BETWEEN 1 AND 128),
            name TEXT NOT NULL
                CHECK(length(trim(name)) BETWEEN 1 AND 256),
            unit TEXT NOT NULL
                CHECK(length(trim(unit)) BETWEEN 1 AND 32),
            active INTEGER NOT NULL DEFAULT 1
                CHECK(active IN (0,1)),
            created_by TEXT NOT NULL
                REFERENCES users(user_id) ON DELETE RESTRICT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) STRICT
    ''',
    "ax_warehouses": '''
        CREATE TABLE main.ax_warehouses (
            id TEXT PRIMARY KEY NOT NULL,
            code TEXT NOT NULL COLLATE NOCASE UNIQUE
                CHECK(length(trim(code)) BETWEEN 1 AND 64),
            name TEXT NOT NULL
                CHECK(length(trim(name)) BETWEEN 1 AND 256),
            active INTEGER NOT NULL DEFAULT 1
                CHECK(active IN (0,1))
        ) STRICT
    ''',
    "ax_components": '''
        CREATE TABLE main.ax_components (
            id TEXT PRIMARY KEY NOT NULL,
            material_id TEXT NOT NULL
                REFERENCES ax_materials(id) ON DELETE RESTRICT,
            serial_number TEXT NOT NULL COLLATE NOCASE
                CHECK(length(trim(serial_number)) BETWEEN 1 AND 128),
            active INTEGER NOT NULL DEFAULT 1
                CHECK(active IN (0,1)),
            UNIQUE(material_id, serial_number)
        ) STRICT
    ''',
    "ax_stock_movements": '''
        CREATE TABLE main.ax_stock_movements (
            id TEXT PRIMARY KEY NOT NULL,
            material_id TEXT NOT NULL
                REFERENCES ax_materials(id) ON DELETE RESTRICT,
            warehouse_id TEXT NOT NULL
                REFERENCES ax_warehouses(id) ON DELETE RESTRICT,
            quantity_delta INTEGER NOT NULL
                CHECK(quantity_delta BETWEEN -1000000000 AND 1000000000
                    AND quantity_delta != 0),
            actor_id TEXT NOT NULL
                REFERENCES users(user_id) ON DELETE RESTRICT,
            reason TEXT NOT NULL
                CHECK(length(trim(reason)) BETWEEN 1 AND 1000),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) STRICT
    ''',
    "ax_component_installations": '''
        CREATE TABLE main.ax_component_installations (
            id TEXT PRIMARY KEY NOT NULL,
            event_sequence INTEGER NOT NULL UNIQUE
                CHECK(event_sequence > 0),
            component_id TEXT NOT NULL
                REFERENCES ax_components(id) ON DELETE RESTRICT,
            configuration_id TEXT NOT NULL
                REFERENCES ax_aircraft_configurations(id)
                ON DELETE RESTRICT,
            event_type TEXT NOT NULL
                CHECK(event_type IN ('INSTALL','REMOVE')),
            actor_id TEXT NOT NULL
                REFERENCES users(user_id) ON DELETE RESTRICT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) STRICT
    ''',
    "ax_personnel": '''
        CREATE TABLE main.ax_personnel (
            id TEXT PRIMARY KEY NOT NULL,
            employee_number TEXT NOT NULL COLLATE NOCASE UNIQUE
                CHECK(length(trim(employee_number)) BETWEEN 1 AND 64),
            user_id TEXT UNIQUE
                REFERENCES users(user_id) ON DELETE RESTRICT,
            department_id TEXT NOT NULL
                REFERENCES departments(department_id)
                ON DELETE RESTRICT,
            full_name TEXT NOT NULL
                CHECK(length(trim(full_name)) BETWEEN 1 AND 256),
            job_title TEXT NOT NULL DEFAULT ''
                CHECK(length(job_title)<=256),
            active INTEGER NOT NULL DEFAULT 1
                CHECK(active IN (0,1))
        ) STRICT
    ''',
    "ax_leave_types": '''
        CREATE TABLE main.ax_leave_types (
            id TEXT PRIMARY KEY NOT NULL,
            code TEXT NOT NULL COLLATE NOCASE UNIQUE
                CHECK(length(trim(code)) BETWEEN 1 AND 64),
            name TEXT NOT NULL
                CHECK(length(trim(name)) BETWEEN 1 AND 128),
            active INTEGER NOT NULL DEFAULT 1
                CHECK(active IN (0,1))
        ) STRICT
    ''',
    "ax_leave_requests": '''
        CREATE TABLE main.ax_leave_requests (
            id TEXT PRIMARY KEY NOT NULL,
            personnel_id TEXT NOT NULL
                REFERENCES ax_personnel(id) ON DELETE RESTRICT,
            leave_type_id TEXT NOT NULL
                REFERENCES ax_leave_types(id) ON DELETE RESTRICT,
            start_date TEXT NOT NULL
                CHECK(date(start_date,'+0 days') IS NOT NULL
                    AND date(start_date,'+0 days')=start_date),
            end_date TEXT NOT NULL
                CHECK(date(end_date,'+0 days') IS NOT NULL
                    AND date(end_date,'+0 days')=end_date),
            requested_minutes INTEGER NOT NULL
                CHECK(requested_minutes BETWEEN 1 AND 525600),
            created_by TEXT NOT NULL
                REFERENCES users(user_id) ON DELETE RESTRICT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            CHECK(end_date>=start_date)
        ) STRICT
    ''',
    "ax_leave_ledger": '''
        CREATE TABLE main.ax_leave_ledger (
            id TEXT PRIMARY KEY NOT NULL,
            personnel_id TEXT NOT NULL
                REFERENCES ax_personnel(id) ON DELETE RESTRICT,
            leave_type_id TEXT NOT NULL
                REFERENCES ax_leave_types(id) ON DELETE RESTRICT,
            minutes_delta INTEGER NOT NULL
                CHECK(minutes_delta BETWEEN -525600 AND 525600
                    AND minutes_delta != 0),
            request_id TEXT
                REFERENCES ax_leave_requests(id) ON DELETE RESTRICT,
            actor_id TEXT NOT NULL
                REFERENCES users(user_id) ON DELETE RESTRICT,
            reason TEXT NOT NULL
                CHECK(length(trim(reason)) BETWEEN 1 AND 1000),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) STRICT
    ''',
}

INDEXES = {
    "ax_stock_lookup": '''
        CREATE INDEX main.ax_stock_lookup
        ON ax_stock_movements(material_id,warehouse_id)
    ''',
    "ax_installation_lookup": '''
        CREATE INDEX main.ax_installation_lookup
        ON ax_component_installations(component_id,created_at)
    ''',
    "ax_personnel_department": '''
        CREATE INDEX main.ax_personnel_department
        ON ax_personnel(department_id,active)
    ''',
    "ax_leave_request_lookup": '''
        CREATE INDEX main.ax_leave_request_lookup
        ON ax_leave_requests(personnel_id,start_date,end_date)
    ''',
    "ax_leave_balance_lookup": '''
        CREATE INDEX main.ax_leave_balance_lookup
        ON ax_leave_ledger(personnel_id,leave_type_id)
    ''',
}

IMMUTABLE_TABLES = (
    "ax_stock_movements",
    "ax_component_installations",
    "ax_leave_requests",
    "ax_leave_ledger",
)

TRIGGERS = {}

for table in IMMUTABLE_TABLES:
    for action in ("UPDATE","DELETE"):
        name = table + "_no_" + action.lower()
        TRIGGERS[name] = f'''
            CREATE TRIGGER main.{name}
            BEFORE {action} ON {table}
            BEGIN
                SELECT RAISE(ABORT,'Immutable operations history');
            END
        '''

    name = table + "_no_replace"
    TRIGGERS[name] = f'''
        CREATE TRIGGER main.{name}
        BEFORE INSERT ON {table}
        WHEN EXISTS (
            SELECT 1 FROM {table} WHERE id=NEW.id OR rowid=NEW.rowid
        )
        BEGIN
            SELECT RAISE(ABORT,'History replacement denied');
        END
    '''

TRIGGERS["ax_stock_no_negative"] = '''
    CREATE TRIGGER main.ax_stock_no_negative
    BEFORE INSERT ON ax_stock_movements
    WHEN NEW.quantity_delta + COALESCE((
        SELECT SUM(quantity_delta)
        FROM ax_stock_movements
        WHERE material_id=NEW.material_id
          AND warehouse_id=NEW.warehouse_id
    ),0)<0
    BEGIN
        SELECT RAISE(ABORT,'Insufficient stock');
    END
'''

TRIGGERS["ax_leave_request_identity"] = '''
    CREATE TRIGGER main.ax_leave_request_identity
    BEFORE INSERT ON ax_leave_ledger
    WHEN NEW.request_id IS NOT NULL
      AND NOT EXISTS (
        SELECT 1 FROM ax_leave_requests
        WHERE id=NEW.request_id
          AND personnel_id=NEW.personnel_id
          AND leave_type_id=NEW.leave_type_id
      )
    BEGIN
        SELECT RAISE(ABORT,'Leave request identity mismatch');
    END
'''

TRIGGERS["ax_leave_no_negative"] = '''
    CREATE TRIGGER main.ax_leave_no_negative
    BEFORE INSERT ON ax_leave_ledger
    WHEN NEW.minutes_delta + COALESCE((
        SELECT SUM(minutes_delta)
        FROM ax_leave_ledger
        WHERE personnel_id=NEW.personnel_id
          AND leave_type_id=NEW.leave_type_id
    ),0)<0
    BEGIN
        SELECT RAISE(ABORT,'Insufficient leave balance');
    END
'''


TRIGGERS["ax_installation_state_guard"] = '''
    CREATE TRIGGER main.ax_installation_state_guard
    BEFORE INSERT ON ax_component_installations
    WHEN (
        NEW.event_type='INSTALL'
        AND (
            COALESCE((
                SELECT event_type
                FROM ax_component_installations
                WHERE component_id=NEW.component_id
                ORDER BY event_sequence DESC LIMIT 1
            ),'REMOVE')='INSTALL'
            OR NOT EXISTS (
                SELECT 1 FROM ax_components
                WHERE id=NEW.component_id AND active=1
            )
        )
    ) OR (
        NEW.event_type='REMOVE'
        AND NOT EXISTS (
            SELECT 1 FROM ax_component_installations
            WHERE event_sequence=(
                SELECT MAX(event_sequence)
                FROM ax_component_installations
                WHERE component_id=NEW.component_id
            )
            AND event_type='INSTALL'
            AND configuration_id=NEW.configuration_id
        )
    )
    BEGIN
        SELECT RAISE(ABORT,'Invalid installation transition');
    END
'''

TRIGGERS["ax_leave_debit_guard"] = '''
    CREATE TRIGGER main.ax_leave_debit_guard
    BEFORE INSERT ON ax_leave_ledger
    WHEN NEW.request_id IS NOT NULL
    AND (
        NEW.minutes_delta >= 0
        OR NOT EXISTS (
            SELECT 1 FROM ax_leave_requests
            WHERE id=NEW.request_id
            AND requested_minutes=-NEW.minutes_delta
        )
        OR EXISTS (
            SELECT 1 FROM ax_leave_ledger
            WHERE request_id=NEW.request_id
        )
    )
    BEGIN
        SELECT RAISE(ABORT,'Invalid or duplicate leave debit');
    END
'''

TRIGGERS["ax_stock_active_guard"] = '''
    CREATE TRIGGER main.ax_stock_active_guard
    BEFORE INSERT ON ax_stock_movements
    WHEN NOT EXISTS (
        SELECT 1 FROM ax_materials
        WHERE id=NEW.material_id AND active=1
    ) OR NOT EXISTS (
        SELECT 1 FROM ax_warehouses
        WHERE id=NEW.warehouse_id AND active=1
    )
    BEGIN
        SELECT RAISE(ABORT,'Inactive stock identity');
    END
'''

TRIGGERS["ax_leave_active_guard"] = '''
    CREATE TRIGGER main.ax_leave_active_guard
    BEFORE INSERT ON ax_leave_requests
    WHEN NOT EXISTS (
        SELECT 1 FROM ax_personnel
        WHERE id=NEW.personnel_id AND active=1
    ) OR NOT EXISTS (
        SELECT 1 FROM ax_leave_types
        WHERE id=NEW.leave_type_id AND active=1
    )
    BEGIN
        SELECT RAISE(ABORT,'Inactive leave identity');
    END
'''


TRIGGERS["ax_installation_sequence_guard"] = '''
    CREATE TRIGGER main.ax_installation_sequence_guard
    BEFORE INSERT ON ax_component_installations
    WHEN NEW.event_sequence IS NULL
    OR NEW.event_sequence != (
        SELECT COALESCE(MAX(event_sequence),0)+1
        FROM ax_component_installations
    )
    BEGIN
        SELECT RAISE(ABORT,'Invalid installation sequence');
    END
'''

TRIGGERS["ax_installation_sequence_no_replace"] = '''
    CREATE TRIGGER main.ax_installation_sequence_no_replace
    BEFORE INSERT ON ax_component_installations
    WHEN EXISTS (
        SELECT 1 FROM ax_component_installations
        WHERE event_sequence=NEW.event_sequence
    )
    BEGIN
        SELECT RAISE(ABORT,'Sequence replacement denied');
    END
'''

TRIGGERS["ax_component_active_material_guard"] = '''
    CREATE TRIGGER main.ax_component_active_material_guard
    BEFORE INSERT ON ax_components
    WHEN NOT EXISTS (
        SELECT 1 FROM ax_materials
        WHERE id=NEW.material_id AND active=1
    )
    BEGIN
        SELECT RAISE(ABORT,'Inactive material');
    END
'''

TRIGGERS["ax_personnel_active_department_guard"] = '''
    CREATE TRIGGER main.ax_personnel_active_department_guard
    BEFORE INSERT ON ax_personnel
    WHEN NOT EXISTS (
        SELECT 1 FROM departments
        WHERE department_id=NEW.department_id AND is_active=1
    )
    OR (
        NEW.user_id IS NOT NULL
        AND NOT EXISTS (
            SELECT 1 FROM users
            WHERE user_id=NEW.user_id AND digest!='!disabled'
        )
    )
    BEGIN
        SELECT RAISE(ABORT,'Inactive personnel identity');
    END
'''

TRIGGERS["ax_leave_ledger_active_guard"] = '''
    CREATE TRIGGER main.ax_leave_ledger_active_guard
    BEFORE INSERT ON ax_leave_ledger
    WHEN NOT EXISTS (
        SELECT 1 FROM ax_personnel
        WHERE id=NEW.personnel_id AND active=1
    )
    OR NOT EXISTS (
        SELECT 1 FROM ax_leave_types
        WHERE id=NEW.leave_type_id AND active=1
    )
    BEGIN
        SELECT RAISE(ABORT,'Inactive leave identity');
    END
'''

OBJECTS = {**TABLES, **INDEXES, **TRIGGERS}

def normalized(sql):
    return " ".join(sql.replace("main.", "").split())

def require_context(connection):
    if not connection.in_transaction:
        raise OperationsSchemaError("Active transaction required")

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise OperationsSchemaError("Foreign keys required")

    if connection.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] != 5:
        raise OperationsSchemaError("V5 required")

    parents = {
        row[0] for row in connection.execute(
            "SELECT name FROM main.sqlite_schema WHERE type='table'"
        )
    }

    required = {
        "users", "departments",
        "ax_aircraft_configurations"
    }

    if not required.issubset(parents):
        raise OperationsSchemaError("Parent schema unavailable")

def verify_operations_schema(connection):
    require_context(connection)

    for name, expected in OBJECTS.items():
        row = connection.execute(
            "SELECT sql FROM main.sqlite_schema WHERE name=?",
            (name,)
        ).fetchone()

        if row is None or normalized(row[0]) != normalized(expected):
            raise OperationsSchemaError(
                "Operations schema mismatch: " + name
            )

def install_operations_schema(connection):
    require_context(connection)

    connection.execute("SAVEPOINT ax_operations_install")

    try:
        existing = {
            row[0] for row in connection.execute(
                "SELECT name FROM main.sqlite_schema"
            )
        }

        present = existing.intersection(OBJECTS)

        if present and present != set(OBJECTS):
            raise OperationsSchemaError(
                "Partial operations schema detected"
            )

        if not present:
            for statement in OBJECTS.values():
                connection.execute(statement)

        verify_operations_schema(connection)

        if connection.execute(
            "PRAGMA main.foreign_key_check"
        ).fetchone() is not None:
            raise OperationsSchemaError("Foreign key violation")

        connection.execute("RELEASE ax_operations_install")

    except BaseException:
        connection.execute(
            "ROLLBACK TO ax_operations_install"
        )
        connection.execute(
            "RELEASE ax_operations_install"
        )
        raise
