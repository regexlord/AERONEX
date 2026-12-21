from datetime import datetime, timedelta, timezone

import pytest

from backend.database.provider import sqlite3

from backend.permissions.department_repository import (
    DepartmentPersistenceError,
    DepartmentAuthorizationError,
    install_department_schema,
    get_department,
    insert_department,
    edit_department,
    change_department_status,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
VIEWER = "22345678-1234-4234-8234-123456789abc"
LIMITED = "32345678-1234-4234-8234-123456789abc"
DISABLED = "42345678-1234-4234-8234-123456789abc"
MISSING = "52345678-1234-4234-8234-123456789abc"

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=1)


@pytest.fixture
def connection():

    c = sqlite3.connect(":memory:")

    try:

        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA recursive_triggers=ON")

        c.execute("""
            CREATE TABLE users (
                user_id TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL,
                digest TEXT NOT NULL
            )
        """)

        c.executemany(
            "INSERT INTO users VALUES (?,?,?)",
            [
                (ADMIN, "01", "active"),
                (VIEWER, "02", "active"),
                (LIMITED, "03", "active"),
                (DISABLED, "01", "!disabled"),
            ],
        )

        c.commit()
        c.execute("BEGIN IMMEDIATE")

        install_department_schema(c)

        c.commit()

        yield c

    finally:

        c.close()


@pytest.fixture
def department(connection):

    connection.execute("BEGIN IMMEDIATE")

    result = insert_department(
        connection, ADMIN, "Engineering", now=NOW
    )

    connection.commit()

    return result


def test_create_roundtrip(connection, department):

    assert get_department(
        connection, department.department_id
    ) == department

    assert department.created_by == ADMIN
    assert department.is_active is True

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize(
    "name",
    [
        "engineering",
        "ENGINEERING",
        " Engineering ",
        "ＥＮＧＩＮＥＥＲＩＮＧ",
    ],
)
def test_duplicate_name(
    connection, department, name
):

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        insert_department(
            connection, ADMIN, name, now=NOW
        )

    assert connection.execute(
        "SELECT COUNT(*) FROM departments"
    ).fetchone()[0] == 1

    connection.rollback()


def test_rename(connection, department):

    connection.execute("BEGIN IMMEDIATE")

    result = edit_department(
        connection,
        ADMIN,
        department.department_id,
        name="Research",
        description="New description",
        now=LATER,
    )

    connection.commit()

    assert result.department_id == department.department_id
    assert result.created_at == department.created_at
    assert result.created_by == ADMIN
    assert result.updated_at == LATER
    assert result.name == "Research"
    assert result.description == "New description"

    assert get_department(
        connection, result.department_id
    ) == result


def test_rename_conflict(connection, department):

    connection.execute("BEGIN IMMEDIATE")

    other = insert_department(
        connection, ADMIN, "Quality", now=NOW
    )

    with pytest.raises(sqlite3.IntegrityError):
        edit_department(
            connection,
            ADMIN,
            other.department_id,
            name="Engineering",
            now=LATER,
        )

    assert get_department(
        connection, other.department_id
    ) == other

    connection.rollback()


def test_lifecycle(connection, department):

    connection.execute("BEGIN IMMEDIATE")

    inactive = change_department_status(
        connection,
        ADMIN,
        department.department_id,
        False,
        now=LATER,
    )

    connection.commit()

    assert inactive.is_active is False

    assert get_department(
        connection, department.department_id
    ) == inactive

    connection.execute("BEGIN IMMEDIATE")

    active = change_department_status(
        connection,
        ADMIN,
        department.department_id,
        True,
        now=LATER + timedelta(hours=1),
    )

    connection.commit()

    assert active.is_active is True
    assert active.department_id == department.department_id
    assert active.created_at == department.created_at


def test_inactive_name_remains_reserved(
    connection, department
):

    connection.execute("BEGIN IMMEDIATE")

    change_department_status(
        connection,
        ADMIN,
        department.department_id,
        False,
        now=LATER,
    )

    with pytest.raises(sqlite3.IntegrityError):
        insert_department(
            connection, ADMIN, "Engineering", now=LATER
        )

    connection.rollback()


@pytest.mark.parametrize(
    "actor",
    [VIEWER, LIMITED, DISABLED, MISSING, None, ""],
)
@pytest.mark.parametrize(
    "operation",
    ["create", "edit", "status"],
)
def test_unauthorized_mutation(
    connection, department, actor, operation
):

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentAuthorizationError):

        if operation == "create":

            insert_department(
                connection, actor, "Quality", now=NOW
            )

        elif operation == "edit":

            edit_department(
                connection,
                actor,
                department.department_id,
                name="Quality",
                now=LATER,
            )

        else:

            change_department_status(
                connection,
                actor,
                department.department_id,
                False,
                now=LATER,
            )

    assert get_department(
        connection, department.department_id
    ) == department

    assert connection.execute(
        "SELECT COUNT(*) FROM departments"
    ).fetchone()[0] == 1

    connection.rollback()


@pytest.mark.parametrize(
    "field,value",
    [
        ("department_id", MISSING),
        ("created_by", VIEWER),
        ("created_at", "2025-01-01T00:00:00.000000+00:00"),
        ("updated_at", "2025-01-01T00:00:00.000000+00:00"),
        ("is_active", 2),
        ("is_active", -1),
        ("name", ""),
        ("name_key", ""),
        ("description", "x" * 2001),
    ],
)
def test_database_constraints(
    connection, department, field, value
):

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            f"UPDATE departments SET {field}=? "
            "WHERE department_id=?",
            (value, department.department_id),
        )

    assert get_department(
        connection, department.department_id
    ) == department

    connection.rollback()


def test_physical_delete_blocked(
    connection, department
):

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "DELETE FROM departments "
            "WHERE department_id=?",
            (department.department_id,),
        )

    connection.rollback()

    assert get_department(
        connection, department.department_id
    ) == department


@pytest.mark.parametrize(
    "collision",
    ["identity", "name_key"],
)
def test_replace_blocked(
    connection, department, collision
):

    connection.execute("PRAGMA recursive_triggers=OFF")

    row = list(connection.execute(
        "SELECT * FROM departments"
    ).fetchone())

    if collision == "identity":
        row[1] = "Replacement"
        row[2] = "replacement"
    else:
        row[0] = MISSING

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "INSERT OR REPLACE INTO departments "
            "VALUES (?,?,?,?,?,?,?,?)",
            row,
        )

    connection.rollback()

    assert get_department(
        connection, department.department_id
    ) == department


def test_creator_foreign_key(
    connection, department
):

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "DELETE FROM users WHERE user_id=?",
            (ADMIN,),
        )

    connection.rollback()


def test_missing_creator_foreign_key(
    connection, department
):

    row = list(connection.execute(
        "SELECT * FROM departments"
    ).fetchone())

    row[0] = MISSING
    row[1] = "Other"
    row[2] = "other"
    row[5] = MISSING

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "INSERT INTO departments "
            "VALUES (?,?,?,?,?,?,?,?)",
            row,
        )

    connection.rollback()


def test_transaction_required(connection):

    with pytest.raises(DepartmentPersistenceError):
        insert_department(
            connection, ADMIN, "Quality", now=NOW
        )


def test_foreign_keys_required(connection):

    connection.execute("PRAGMA foreign_keys=OFF")
    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentPersistenceError):
        insert_department(
            connection, ADMIN, "Quality", now=NOW
        )

    connection.rollback()


def test_create_rollback(connection):

    connection.execute("BEGIN IMMEDIATE")

    department = insert_department(
        connection, ADMIN, "Quality", now=NOW
    )

    connection.rollback()

    assert get_department(
        connection, department.department_id
    ) is None


def test_edit_rollback(connection, department):

    connection.execute("BEGIN IMMEDIATE")

    edit_department(
        connection,
        ADMIN,
        department.department_id,
        name="Quality",
        now=LATER,
    )

    connection.rollback()

    assert get_department(
        connection, department.department_id
    ) == department


def test_status_rollback(connection, department):

    connection.execute("BEGIN IMMEDIATE")

    change_department_status(
        connection,
        ADMIN,
        department.department_id,
        False,
        now=LATER,
    )

    connection.rollback()

    assert get_department(
        connection, department.department_id
    ) == department


def test_corrupted_name_key_detected(
    connection, department
):

    connection.execute(
        "UPDATE departments SET name_key=?",
        ("incorrect",),
    )

    with pytest.raises(DepartmentPersistenceError):
        get_department(
            connection, department.department_id
        )

    connection.rollback()


def test_database_integrity(connection, department):

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
