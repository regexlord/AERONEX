"""Additive maintenance extension; caller owns the V5 migration transaction."""
class MaintenanceSchemaError(RuntimeError):
    pass

TABLES = {
    "ax_maintenance_plans": """
        CREATE TABLE main.ax_maintenance_plans (
            id TEXT PRIMARY KEY NOT NULL,
            configuration_id TEXT NOT NULL REFERENCES ax_aircraft_configurations(id),
            title TEXT NOT NULL CHECK(length(trim(title)) BETWEEN 1 AND 256),
            due_date TEXT NOT NULL CHECK(date(due_date,'+0 days') IS NOT NULL AND date(due_date,'+0 days')=due_date),
            actor_id TEXT NOT NULL REFERENCES users(user_id),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) STRICT
    """,
    "ax_work_orders": """
        CREATE TABLE main.ax_work_orders (
            id TEXT PRIMARY KEY NOT NULL,
            plan_id TEXT NOT NULL REFERENCES ax_maintenance_plans(id),
            component_id TEXT NOT NULL REFERENCES ax_components(id),
            code TEXT NOT NULL COLLATE NOCASE UNIQUE CHECK(length(code) BETWEEN 1 AND 64),
            classification TEXT NOT NULL CHECK(length(trim(classification)) BETWEEN 1 AND 128),
            title TEXT NOT NULL CHECK(length(trim(title)) BETWEEN 1 AND 256),
            actor_id TEXT NOT NULL REFERENCES users(user_id),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) STRICT
    """,
    "ax_work_order_documents": """
        CREATE TABLE main.ax_work_order_documents (
            id TEXT PRIMARY KEY NOT NULL,
            work_order_id TEXT NOT NULL REFERENCES ax_work_orders(id),
            record_id INTEGER NOT NULL REFERENCES record_identity_registry(record_id),
            actor_id TEXT NOT NULL REFERENCES users(user_id),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(work_order_id,record_id)
        ) STRICT
    """,
    "ax_work_order_completions": """
        CREATE TABLE main.ax_work_order_completions (
            id TEXT PRIMARY KEY NOT NULL,
            work_order_id TEXT NOT NULL UNIQUE REFERENCES ax_work_orders(id),
            actor_id TEXT NOT NULL REFERENCES users(user_id),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) STRICT
    """,
}
OBJECTS = dict(TABLES)
for table in TABLES:
    for operation in ("UPDATE", "DELETE"):
        name = table + "_no_" + operation.lower()
        OBJECTS[name] = f"""CREATE TRIGGER main.{name}
            BEFORE {operation} ON {table}
            BEGIN SELECT RAISE(ABORT,'Immutable maintenance history'); END"""
    name = table + "_no_replace"
    extra = {
        "ax_work_orders": " OR code=NEW.code",
        "ax_work_order_documents": " OR (work_order_id=NEW.work_order_id AND record_id=NEW.record_id)",
        "ax_work_order_completions": " OR work_order_id=NEW.work_order_id",
    }.get(table, "")
    OBJECTS[name] = f"""CREATE TRIGGER main.{name}
        BEFORE INSERT ON {table}
        WHEN EXISTS(SELECT 1 FROM {table} WHERE id=NEW.id OR rowid=NEW.rowid{extra})
        BEGIN SELECT RAISE(ABORT,'Maintenance replacement denied'); END"""
OBJECTS["ax_work_order_closed_link"] = """CREATE TRIGGER main.ax_work_order_closed_link
    BEFORE INSERT ON ax_work_order_documents
    WHEN EXISTS(SELECT 1 FROM ax_work_order_completions WHERE work_order_id=NEW.work_order_id)
    BEGIN SELECT RAISE(ABORT,'Completed order'); END"""
OBJECTS["ax_work_order_installation_guard"] = """CREATE TRIGGER main.ax_work_order_installation_guard
    BEFORE INSERT ON ax_work_orders
    WHEN NOT EXISTS(
        SELECT 1 FROM ax_component_installations i
        JOIN ax_maintenance_plans p ON p.id=NEW.plan_id
        JOIN ax_components c ON c.id=i.component_id
        WHERE i.component_id=NEW.component_id AND c.active=1
        AND i.configuration_id=p.configuration_id AND i.event_type='INSTALL'
        AND i.event_sequence=(SELECT MAX(x.event_sequence) FROM ax_component_installations x WHERE x.component_id=i.component_id)
    )
    BEGIN SELECT RAISE(ABORT,'Component not installed on configuration'); END"""

def _context(c):
    if not c.in_transaction or c.execute("PRAGMA foreign_keys").fetchone()[0] != 1 or c.execute("PRAGMA main.user_version").fetchone()[0] != 5:
        raise MaintenanceSchemaError("V5 migration transaction required")

def _norm(sql):
    return " ".join(sql.replace("main.", "").split())

def verify_maintenance_schema(c):
    _context(c)
    for name, sql in OBJECTS.items():
        row = c.execute("SELECT sql FROM main.sqlite_schema WHERE name=?", (name,)).fetchone()
        if row is None or _norm(row[0]) != _norm(sql):
            raise MaintenanceSchemaError("Maintenance schema mismatch: " + name)

def install_maintenance_schema(c):
    _context(c)
    c.execute("SAVEPOINT ax_maintenance_install")
    try:
        present = {r[0] for r in c.execute("SELECT name FROM main.sqlite_schema")} & set(OBJECTS)
        if present and present != set(OBJECTS):
            raise MaintenanceSchemaError("Partial maintenance schema")
        if not present:
            for sql in OBJECTS.values():
                c.execute(sql)
        verify_maintenance_schema(c)
        if c.execute("PRAGMA main.foreign_key_check").fetchone() is not None:
            raise MaintenanceSchemaError("Maintenance foreign key violation")
        c.execute("RELEASE ax_maintenance_install")
    except BaseException:
        c.execute("ROLLBACK TO ax_maintenance_install")
        c.execute("RELEASE ax_maintenance_install")
        raise
