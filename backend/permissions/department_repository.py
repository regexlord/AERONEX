"""Department persistence primitives.

Candidate schema for a future migration.
No automatic database initialization or commit.
Callers own transaction and session authorization.
"""

from datetime import datetime

from backend.permissions.departments import (
    Department,
    create_department,
    update_department,
    set_department_active,
    validate_identity,
)

from backend.permissions.roles import is_admin


DEPARTMENT_SCHEMA_VERSION = "1.0.0"


SCHEMA_STATEMENTS = (
    """
    CREATE TABLE departments (
        department_id TEXT PRIMARY KEY NOT NULL
            CHECK(length(department_id)=36),
        name TEXT NOT NULL
            CHECK(length(name) BETWEEN 1 AND 120),
        name_key TEXT NOT NULL UNIQUE
            CHECK(length(name_key)>0),
        description TEXT NOT NULL DEFAULT ''
            CHECK(length(description)<=2000),
        is_active INTEGER NOT NULL DEFAULT 1
            CHECK(is_active IN (0,1)),
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        CHECK(updated_at>=created_at),
        FOREIGN KEY(created_by)
            REFERENCES users(user_id)
            ON DELETE RESTRICT
    )
    """,
    """
    CREATE TRIGGER departments_protect_identity
    BEFORE UPDATE ON departments
    WHEN NEW.department_id IS NOT OLD.department_id
      OR NEW.created_by IS NOT OLD.created_by
      OR NEW.created_at IS NOT OLD.created_at
    BEGIN
        SELECT RAISE(ABORT, 'Department identity is immutable');
    END
    """,
    """
    CREATE TRIGGER departments_prevent_delete
    BEFORE DELETE ON departments
    BEGIN
        SELECT RAISE(ABORT, 'Deactivate department instead');
    END
    """,
    """
    CREATE TRIGGER departments_prevent_time_regression
    BEFORE UPDATE ON departments
    WHEN NEW.updated_at < OLD.updated_at
    BEGIN
        SELECT RAISE(ABORT, 'Department timestamp regression');
    END
    """,
    """
    CREATE TRIGGER departments_prevent_replacement
    BEFORE INSERT ON departments
    WHEN EXISTS (
        SELECT 1 FROM departments
        WHERE department_id=NEW.department_id
           OR name_key=NEW.name_key
    )
    BEGIN
        SELECT RAISE(ABORT, 'Department already exists');
    END
    """,
)


class DepartmentPersistenceError(RuntimeError):
    pass


class DepartmentAuthorizationError(
    DepartmentPersistenceError
):
    pass


def require_write_context(connection):

    if not connection.in_transaction:
        raise DepartmentPersistenceError(
            "Active transaction required"
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise DepartmentPersistenceError(
            "Foreign keys must be enabled"
        )

    if connection.execute(
        "PRAGMA query_only"
    ).fetchone()[0] != 0:
        raise DepartmentPersistenceError(
            "Writable connection required"
        )


def install_department_schema(connection):

    require_write_context(connection)

    for statement in SCHEMA_STATEMENTS:
        connection.execute(statement)


def require_admin_identity(connection, actor_id):

    require_write_context(connection)

    try:
        validate_identity(actor_id)
    except ValueError:
        raise DepartmentAuthorizationError(
            "Invalid actor identity"
        ) from None

    row = connection.execute(
        "SELECT role FROM users "
        "WHERE user_id=? AND digest!='!disabled'",
        (actor_id,),
    ).fetchone()

    if row is None or not is_admin(row[0]):
        raise DepartmentAuthorizationError(
            "Active administrator required"
        )


def encode_timestamp(value):

    return value.isoformat(timespec="microseconds")


def get_department(connection, department_id):

    validate_identity(department_id)

    row = connection.execute(
        "SELECT department_id,name,name_key,description,"
        "is_active,created_by,created_at,updated_at "
        "FROM departments WHERE department_id=?",
        (department_id,),
    ).fetchone()

    if row is None:
        return None

    if type(row[4]) is not int or row[4] not in (0,1):
        raise DepartmentPersistenceError(
            "Invalid stored department status"
        )

    department = Department(
        department_id=row[0],
        name=row[1],
        description=row[3],
        is_active=bool(row[4]),
        created_by=row[5],
        created_at=datetime.fromisoformat(row[6]),
        updated_at=datetime.fromisoformat(row[7]),
    )

    if row[2] != department.name_key:
        raise DepartmentPersistenceError(
            "Invalid stored department name key"
        )

    if (
        row[6] != encode_timestamp(department.created_at)
        or row[7] != encode_timestamp(department.updated_at)
    ):
        raise DepartmentPersistenceError(
            "Noncanonical stored timestamps"
        )

    return department


def insert_department(
    connection,
    actor_id,
    name,
    *,
    description="",
    now=None,
):

    require_admin_identity(connection, actor_id)

    department = create_department(
        name,
        actor_id,
        description=description,
        now=now,
    )

    connection.execute(
        "INSERT INTO departments "
        "(department_id,name,name_key,description,"
        "is_active,created_by,created_at,updated_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (
            department.department_id,
            department.name,
            department.name_key,
            department.description,
            int(department.is_active),
            department.created_by,
            encode_timestamp(department.created_at),
            encode_timestamp(department.updated_at),
        ),
    )

    return department


def _require_department(connection, department_id):

    department = get_department(
        connection, department_id
    )

    if department is None:
        raise DepartmentPersistenceError(
            "Department not found"
        )

    return department


def _persist_update(connection, department):

    result = connection.execute(
        "UPDATE departments SET "
        "name=?,name_key=?,description=?,"
        "is_active=?,updated_at=? "
        "WHERE department_id=?",
        (
            department.name,
            department.name_key,
            department.description,
            int(department.is_active),
            encode_timestamp(department.updated_at),
            department.department_id,
        ),
    )

    if result.rowcount != 1:
        raise DepartmentPersistenceError(
            "Department update failed"
        )

    return department


def edit_department(
    connection,
    actor_id,
    department_id,
    *,
    name=None,
    description=None,
    now=None,
):

    require_admin_identity(connection, actor_id)

    department = _require_department(
        connection, department_id
    )

    updated = update_department(
        department,
        name=name,
        description=description,
        now=now,
    )

    return _persist_update(connection, updated)


def change_department_status(
    connection,
    actor_id,
    department_id,
    active,
    *,
    now=None,
):

    require_admin_identity(connection, actor_id)

    department = _require_department(
        connection, department_id
    )

    updated = set_department_active(
        department, active, now=now
    )

    if updated is department:
        return department

    return _persist_update(connection, updated)
