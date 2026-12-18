from datetime import datetime, timezone

import pytest

from backend.database.provider import sqlite3
from backend.permissions.department_repository import (
    install_department_schema,
    insert_department,
    edit_department,
    change_department_status,
    get_department,
    DepartmentPersistenceError,
)
from backend.permissions.department_constraints import (
    install_department_constraints,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
NOW = datetime(2026,1,1,tzinfo=timezone.utc)


@pytest.fixture(params=[0,1])
def environment(request):
    c = sqlite3.connect(":memory:")

    try:
        c.execute("PRAGMA foreign_keys=ON")
        c.execute(
            f"PRAGMA recursive_triggers={request.param}"
        )

        c.execute('''
            CREATE TABLE users (
                user_id TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL,
                digest TEXT NOT NULL
            )
        ''')

        c.execute(
            "INSERT INTO users VALUES (?,?,?)",
            (ADMIN,"01","active"),
        )

        c.commit()
        c.execute("BEGIN IMMEDIATE")

        install_department_schema(c)

        first = insert_department(
            c,ADMIN,"Engineering",now=NOW
        )

        second = insert_department(
            c,ADMIN,"Quality",now=NOW
        )

        install_department_constraints(c)

        c.commit()

        yield c,first,second

    finally:
        c.close()


def rows(c):
    return c.execute(
        "SELECT * FROM departments ORDER BY department_id"
    ).fetchall()


@pytest.mark.parametrize(
    "conflict",
    ["","OR REPLACE","OR IGNORE","OR FAIL","OR ABORT"],
)
def test_update_collision(environment,conflict):
    c,first,second = environment
    c.execute("BEGIN IMMEDIATE")

    before = rows(c)

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            f"UPDATE {conflict} departments "
            "SET name=?,name_key=? WHERE department_id=?",
            (
                second.name,
                second.name_key,
                first.department_id,
            ),
        )

    assert rows(c)==before


def test_inactive_department_name_reserved(environment):
    c,first,second = environment
    c.execute("BEGIN IMMEDIATE")

    change_department_status(
        c,ADMIN,second.department_id,False,now=NOW
    )

    before = rows(c)

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            "UPDATE OR REPLACE departments "
            "SET name=?,name_key=? WHERE department_id=?",
            (
                second.name,
                second.name_key,
                first.department_id,
            ),
        )

    assert rows(c)==before


def test_normal_rename(environment):
    c,first,second = environment
    c.execute("BEGIN IMMEDIATE")

    edit_department(
        c,ADMIN,first.department_id,
        name="Research and Development",now=NOW,
    )

    updated = get_department(
        c,first.department_id
    )

    assert updated.name=="Research and Development"
    assert updated.department_id==first.department_id
    assert get_department(c,second.department_id)==second


def test_same_name_update(environment):
    c,first,_ = environment
    c.execute("BEGIN IMMEDIATE")

    edit_department(
        c,ADMIN,first.department_id,
        name=first.name,
        description="Updated description",
        now=NOW,
    )

    updated = get_department(
        c,first.department_id
    )

    assert updated.name==first.name
    assert updated.description=="Updated description"


def test_insert_replace_collision(environment):
    c,first,_ = environment
    c.execute("BEGIN IMMEDIATE")

    before = rows(c)

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            "INSERT OR REPLACE INTO departments "
            "SELECT * FROM departments "
            "WHERE department_id=?",
            (first.department_id,),
        )

    assert rows(c)==before


def test_identity_immutable(environment):
    c,first,_ = environment
    c.execute("BEGIN IMMEDIATE")

    before = rows(c)

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            "UPDATE departments SET department_id=? "
            "WHERE department_id=?",
            (
                "92345678-1234-4234-8234-123456789abc",
                first.department_id,
            ),
        )

    assert rows(c)==before


def test_delete_protection(environment):
    c,first,_ = environment
    c.execute("BEGIN IMMEDIATE")

    before = rows(c)

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            "DELETE FROM departments WHERE department_id=?",
            (first.department_id,),
        )

    assert rows(c)==before


def test_collision_preserves_transaction(environment):
    c,first,second = environment
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            "UPDATE OR REPLACE departments "
            "SET name_key=? WHERE department_id=?",
            (second.name_key,first.department_id),
        )

    assert c.in_transaction

    edit_department(
        c,ADMIN,first.department_id,
        description="Transaction remains usable",
        now=NOW,
    )

    c.commit()

    assert get_department(
        c,first.department_id
    ).description=="Transaction remains usable"


def test_rollback(environment):
    c,first,_ = environment

    before = rows(c)

    c.execute("BEGIN IMMEDIATE")

    edit_department(
        c,ADMIN,first.department_id,
        name="Temporary name",now=NOW,
    )

    c.rollback()

    assert rows(c)==before


def test_transaction_required(environment):
    c,_,_ = environment

    with pytest.raises(DepartmentPersistenceError):
        install_department_constraints(c)


def test_foreign_keys_required(environment):
    c,_,_ = environment

    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentPersistenceError):
        install_department_constraints(c)


def test_database_integrity(environment):
    c,_,_ = environment

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]=="ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()==[]
