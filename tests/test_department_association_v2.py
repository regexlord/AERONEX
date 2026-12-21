from datetime import datetime, timezone

import pytest

from backend.database.provider import sqlite3

from backend.permissions.department_repository import (
    install_department_schema,
    insert_department,
    edit_department,
    change_department_status,
    DepartmentAuthorizationError,
    DepartmentPersistenceError,
)

from backend.permissions.department_association import (
    install_department_association_schema,
    assign_user_department,
    remove_user_department,
    get_user_department_id,
    get_effective_department_id,
    DepartmentAssociationError,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
VIEWER = "22345678-1234-4234-8234-123456789abc"
LIMITED = "32345678-1234-4234-8234-123456789abc"
DISABLED = "42345678-1234-4234-8234-123456789abc"
MISSING = "52345678-1234-4234-8234-123456789abc"

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def environment():

    c = sqlite3.connect(":memory:")

    try:

        c.execute("PRAGMA foreign_keys=ON")

        c.execute("""
            CREATE TABLE users (
                user_id TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL,
                digest TEXT NOT NULL,
                department TEXT NOT NULL DEFAULT ''
            )
        """)

        c.executemany(
            "INSERT INTO users VALUES (?,?,?,?)",
            [
                (ADMIN, "01", "active", ""),
                (VIEWER, "02", "active", ""),
                (LIMITED, "03", "active", "Legacy Engineering"),
                (DISABLED, "01", "!disabled", ""),
            ],
        )

        c.execute("""
            CREATE TABLE user_permissions (
                user_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                target TEXT NOT NULL,
                FOREIGN KEY(user_id)
                    REFERENCES users(user_id)
            )
        """)

        c.execute(
            "INSERT INTO user_permissions VALUES (?,?,?)",
            (LIMITED, "record", "1"),
        )

        c.commit()
        c.execute("BEGIN IMMEDIATE")

        install_department_schema(c)
        install_department_association_schema(c)

        first = insert_department(
            c, ADMIN, "Engineering", now=NOW
        )

        second = insert_department(
            c, ADMIN, "Research", now=NOW
        )

        c.commit()

        yield c, first.department_id, second.department_id

    finally:

        c.close()


def permission_snapshot(c):

    return c.execute(
        "SELECT * FROM user_permissions "
        "ORDER BY user_id,scope,target"
    ).fetchall()


def test_existing_users_unassigned(environment):

    c, first, second = environment

    for user_id in (ADMIN, VIEWER, LIMITED, DISABLED):

        assert get_user_department_id(c, user_id) is None

        assert get_effective_department_id(
            c, user_id
        ) is None

    assert c.execute(
        "SELECT department FROM users WHERE user_id=?",
        (LIMITED,),
    ).fetchone()[0] == "Legacy Engineering"


@pytest.mark.parametrize(
    "user_id",
    [ADMIN, VIEWER, LIMITED, DISABLED],
)
def test_assignment(environment, user_id):

    c, first, second = environment

    before = permission_snapshot(c)

    c.execute("BEGIN IMMEDIATE")

    assert assign_user_department(
        c, ADMIN, user_id, first
    ) == first

    c.commit()

    assert get_user_department_id(
        c, user_id
    ) == first

    expected = None if user_id == DISABLED else first

    assert get_effective_department_id(
        c, user_id
    ) == expected

    assert permission_snapshot(c) == before


def test_transfer(environment):

    c, first, second = environment

    before = permission_snapshot(c)

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    c.commit()

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, second
    )

    c.commit()

    assert get_user_department_id(c, LIMITED) == second
    assert get_effective_department_id(c, LIMITED) == second
    assert permission_snapshot(c) == before


def test_remove_association(environment):

    c, first, second = environment

    before = permission_snapshot(c)

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    remove_user_department(
        c, ADMIN, LIMITED
    )

    c.commit()

    assert get_user_department_id(c, LIMITED) is None
    assert get_effective_department_id(c, LIMITED) is None
    assert permission_snapshot(c) == before


def test_idempotent_assignment(environment):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    before = c.total_changes

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    assert c.total_changes == before

    c.commit()


@pytest.mark.parametrize(
    "actor",
    [VIEWER, LIMITED, DISABLED, MISSING, None, ""],
)
@pytest.mark.parametrize(
    "operation",
    ["assign", "remove"],
)
def test_unauthorized_association(
    environment, actor, operation
):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    before = permission_snapshot(c)

    with pytest.raises(DepartmentAuthorizationError):

        if operation == "assign":

            assign_user_department(
                c, actor, LIMITED, second
            )

        else:

            remove_user_department(
                c, actor, LIMITED
            )

    assert get_user_department_id(c, LIMITED) == first
    assert permission_snapshot(c) == before

    c.rollback()


def test_missing_user(environment):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentAssociationError):

        assign_user_department(
            c, ADMIN, MISSING, first
        )

    c.rollback()


def test_missing_department(environment):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentAssociationError):

        assign_user_department(
            c, ADMIN, LIMITED, MISSING
        )

    assert get_user_department_id(c, LIMITED) is None

    c.rollback()


@pytest.mark.parametrize(
    "department_id",
    ["", "invalid", 1, True, [], {}],
)
def test_invalid_department_identity(
    environment, department_id
):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(ValueError):

        assign_user_department(
            c, ADMIN, LIMITED, department_id
        )

    assert get_user_department_id(c, LIMITED) is None

    c.rollback()


def test_inactive_assignment_blocked(environment):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    change_department_status(
        c, ADMIN, first, False, now=NOW
    )

    with pytest.raises(DepartmentAssociationError):

        assign_user_department(
            c, ADMIN, LIMITED, first
        )

    assert get_user_department_id(c, LIMITED) is None

    c.rollback()


def test_deactivation_preserves_membership(environment):

    c, first, second = environment

    before = permission_snapshot(c)

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    change_department_status(
        c, ADMIN, first, False, now=NOW
    )

    c.commit()

    assert get_user_department_id(c, LIMITED) == first
    assert get_effective_department_id(c, LIMITED) is None
    assert permission_snapshot(c) == before


def test_reactivation_restores_eligibility(environment):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    change_department_status(
        c, ADMIN, first, False, now=NOW
    )

    c.commit()

    assert get_effective_department_id(c, LIMITED) is None

    c.execute("BEGIN IMMEDIATE")

    change_department_status(
        c, ADMIN, first, True, now=NOW
    )

    c.commit()

    assert get_effective_department_id(c, LIMITED) == first


def test_rename_preserves_association(environment):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    edit_department(
        c, ADMIN, first,
        name="New Engineering",
        now=NOW,
    )

    c.commit()

    assert get_user_department_id(c, LIMITED) == first
    assert get_effective_department_id(c, LIMITED) == first


def test_disabled_user_not_eligible(environment):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    c.execute(
        "UPDATE users SET digest='!disabled' "
        "WHERE user_id=?",
        (LIMITED,),
    )

    c.commit()

    assert get_user_department_id(c, LIMITED) == first
    assert get_effective_department_id(c, LIMITED) is None


@pytest.mark.parametrize(
    "operation",
    ["insert", "update"],
)
@pytest.mark.parametrize(
    "target",
    ["missing", "inactive"],
)
def test_direct_sql_invalid_association(
    environment, operation, target
):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    change_department_status(
        c, ADMIN, first, False, now=NOW
    )

    department_id = (
        MISSING if target == "missing" else first
    )

    with pytest.raises(sqlite3.IntegrityError):

        if operation == "insert":

            c.execute(
                "INSERT INTO users "
                "(user_id,role,digest,department_id) "
                "VALUES (?,?,?,?)",
                (MISSING, "03", "active", department_id),
            )

        else:

            c.execute(
                "UPDATE users SET department_id=? "
                "WHERE user_id=?",
                (department_id, LIMITED),
            )

    assert get_user_department_id(c, LIMITED) is None

    c.rollback()


def test_transfer_rollback(environment):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, first
    )

    c.commit()

    before = permission_snapshot(c)

    c.execute("BEGIN IMMEDIATE")

    assign_user_department(
        c, ADMIN, LIMITED, second
    )

    c.rollback()

    assert get_user_department_id(c, LIMITED) == first
    assert permission_snapshot(c) == before


def test_transaction_required(environment):

    c, first, second = environment

    with pytest.raises(DepartmentPersistenceError):

        assign_user_department(
            c, ADMIN, LIMITED, first
        )


def test_foreign_keys_required(environment):

    c, first, second = environment

    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentPersistenceError):

        assign_user_department(
            c, ADMIN, LIMITED, first
        )

    c.rollback()


def test_invalid_user_role(environment):

    c, first, second = environment

    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "UPDATE users SET role='99' WHERE user_id=?",
        (LIMITED,),
    )

    with pytest.raises(DepartmentAssociationError):

        assign_user_department(
            c, ADMIN, LIMITED, first
        )

    with pytest.raises(DepartmentAssociationError):

        get_effective_department_id(c, LIMITED)

    c.rollback()


def test_schema_integrity(environment):

    c, first, second = environment

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    indexes = {
        row[1]
        for row in c.execute(
            "PRAGMA index_list(users)"
        )
    }

    assert "idx_users_department_id" in indexes

    foreign_keys = c.execute(
        "PRAGMA foreign_key_list(users)"
    ).fetchall()

    assert any(
        row[2] == "departments"
        and row[3] == "department_id"
        and row[4] == "department_id"
        for row in foreign_keys
    )
