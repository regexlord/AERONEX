"""User-department association primitives.

Candidate schema for future migration.
No automatic initialization or commit.
Session authorization remains the caller's responsibility.
"""

from backend.permissions.departments import (
    validate_identity,
    department_is_eligible,
)

from backend.permissions.department_repository import (
    DepartmentPersistenceError,
    require_write_context,
    require_admin_identity,
    get_department,
)

from backend.permissions.roles import is_valid_role


ASSOCIATION_MODEL_VERSION = "1.0.0"


SCHEMA_STATEMENTS = (
    """
    ALTER TABLE users
    ADD COLUMN department_id TEXT DEFAULT NULL
    REFERENCES departments(department_id)
    ON DELETE RESTRICT
    """,
    """
    CREATE INDEX idx_users_department_id
    ON users(department_id)
    """,
    """
    CREATE TRIGGER users_validate_department_insert
    BEFORE INSERT ON users
    WHEN NEW.department_id IS NOT NULL
      AND NOT EXISTS (
        SELECT 1 FROM departments
        WHERE department_id=NEW.department_id
          AND is_active=1
      )
    BEGIN
        SELECT RAISE(ABORT, 'Invalid active department');
    END
    """,
    """
    CREATE TRIGGER users_validate_department_update
    BEFORE UPDATE OF department_id ON users
    WHEN NEW.department_id IS NOT OLD.department_id
      AND NEW.department_id IS NOT NULL
      AND NOT EXISTS (
        SELECT 1 FROM departments
        WHERE department_id=NEW.department_id
          AND is_active=1
      )
    BEGIN
        SELECT RAISE(ABORT, 'Invalid active department');
    END
    """,
)


class DepartmentAssociationError(
    DepartmentPersistenceError
):
    pass


def install_department_association_schema(connection):

    require_write_context(connection)

    for statement in SCHEMA_STATEMENTS:
        connection.execute(statement)


def _get_user(connection, user_id):

    validate_identity(user_id)

    row = connection.execute(
        "SELECT user_id,role,department_id,digest "
        "FROM users WHERE user_id=?",
        (user_id,),
    ).fetchone()

    if row is None:
        raise DepartmentAssociationError(
            "User not found"
        )

    if not is_valid_role(row[1]):
        raise DepartmentAssociationError(
            "Invalid user role"
        )

    return row


def get_user_department_id(connection, user_id):

    return _get_user(connection, user_id)[2]


def get_effective_department_id(connection, user_id):

    user = _get_user(connection, user_id)

    if user[3] == "!disabled" or user[2] is None:
        return None

    department = get_department(
        connection, user[2]
    )

    if not department_is_eligible(department):
        return None

    return department.department_id


def assign_user_department(
    connection,
    actor_id,
    user_id,
    department_id,
):

    require_admin_identity(connection, actor_id)

    user = _get_user(connection, user_id)

    if department_id is not None:

        validate_identity(department_id)

        department = get_department(
            connection, department_id
        )

        if not department_is_eligible(department):
            raise DepartmentAssociationError(
                "Active department required"
            )

    if user[2] == department_id:
        return department_id

    result = connection.execute(
        "UPDATE users SET department_id=? "
        "WHERE user_id=?",
        (department_id, user_id),
    )

    if result.rowcount != 1:
        raise DepartmentAssociationError(
            "Department assignment failed"
        )

    return department_id


def remove_user_department(
    connection,
    actor_id,
    user_id,
):

    return assign_user_department(
        connection,
        actor_id,
        user_id,
        None,
    )
