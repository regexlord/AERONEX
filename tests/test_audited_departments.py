"""Department audit lifecycle and rollback verification."""

import json

import pytest

from backend.permissions import audited_departments as engine

from backend.permissions.department_repository import (
    get_department,
)

from backend.permissions.department_association import (
    get_user_department_id,
)

from test_permission_audit_writer import environment


def snapshot(c):

    return tuple(
        (
            table,
            tuple(
                tuple(row)
                for row in c.execute(
                    f"SELECT * FROM main.{table} "
                    "ORDER BY rowid"
                ).fetchall()
            ),
        )
        for table in (
            "departments",
            "users",
            "audit_logs",
            "individual_permissions_v2",
            "department_permissions",
        )
    )


def audit_rows(c):

    return c.execute(
        """
        SELECT user_id,action,target_type,
               target_id,old_value,new_value,
               result,details
        FROM main.audit_logs
        WHERE module='permissions'
        AND target_type IN (
            'department',
            'department_membership'
        )
        ORDER BY rowid
        """
    ).fetchall()


def create(env):

    c, admin, _, _ = env

    return engine.create_audited_department(
        c,
        admin,
        "PRIVATE_NAME_SENTINEL",
        description="PRIVATE_DESCRIPTION_SENTINEL",
    )


def test_department_lifecycle(environment):

    c, admin, _, _ = environment

    department = create(environment)
    identity = department.department_id

    edited = engine.edit_audited_department(
        c,
        admin,
        identity,
        name="PRIVATE_EDIT_SENTINEL",
        description="PRIVATE_EDIT_DESCRIPTION",
    )

    assert edited.name == "PRIVATE_EDIT_SENTINEL"

    disabled = engine.set_audited_department_status(
        c, admin, identity, False
    )

    assert disabled.is_active is False

    enabled = engine.set_audited_department_status(
        c, admin, identity, True
    )

    assert enabled.is_active is True

    rows = audit_rows(c)

    assert [row[1] for row in rows] == [
        "DEPARTMENT_CREATED",
        "DEPARTMENT_UPDATED",
        "DEPARTMENT_DEACTIVATED",
        "DEPARTMENT_ACTIVATED",
    ]

    assert all(
        row[0] == admin
        and row[2] == "department"
        and row[3] == identity
        and row[6] == "success"
        for row in rows
    )

    assert rows[0][4] is None

    assert json.loads(rows[2][4])[
        "is_active"
    ] is True

    assert json.loads(rows[2][5])[
        "is_active"
    ] is False

    assert json.loads(rows[1][7])[
        "changed_fields"
    ] == ["description", "name"]

    assert "PRIVATE_" not in str(
        [tuple(row) for row in rows]
    )


def test_membership_lifecycle(environment):

    c, admin, limited, first = environment

    second = create(environment).department_id

    engine.change_audited_membership(
        c, admin, limited, first
    )

    engine.change_audited_membership(
        c, admin, limited, second
    )

    engine.change_audited_membership(
        c, admin, limited, None
    )

    rows = [
        row
        for row in audit_rows(c)
        if row[2] == "department_membership"
    ]

    assert [row[1] for row in rows] == [
        "DEPARTMENT_MEMBER_ASSIGNED",
        "DEPARTMENT_MEMBER_TRANSFERRED",
        "DEPARTMENT_MEMBER_REMOVED",
    ]

    expected = [
        (None, first),
        (first, second),
        (second, None),
    ]

    for row, (old, new) in zip(rows, expected):

        assert row[0] == admin
        assert row[3] == limited

        assert json.loads(row[4]) == {
            "user_id": limited,
            "department_id": old,
        }

        assert json.loads(row[5]) == {
            "user_id": limited,
            "department_id": new,
        }

    assert get_user_department_id(
        c, limited
    ) is None


def prepare_operation(env, operation):

    c, admin, limited, first = env

    if operation == "create":

        return lambda: create(env)

    if operation == "edit":

        return lambda: engine.edit_audited_department(
            c,
            admin,
            first,
            name="Changed Department",
        )

    if operation == "deactivate":

        return lambda: engine.set_audited_department_status(
            c, admin, first, False
        )

    if operation == "activate":

        engine.set_audited_department_status(
            c, admin, first, False
        )

        return lambda: engine.set_audited_department_status(
            c, admin, first, True
        )

    if operation == "assign":

        return lambda: engine.change_audited_membership(
            c, admin, limited, first
        )

    engine.change_audited_membership(
        c, admin, limited, first
    )

    if operation == "remove":

        return lambda: engine.change_audited_membership(
            c, admin, limited, None
        )

    if operation == "transfer":

        second = create(env).department_id

        return lambda: engine.change_audited_membership(
            c, admin, limited, second
        )

    raise AssertionError(operation)


@pytest.mark.parametrize(
    "operation",
    [
        "create",
        "edit",
        "activate",
        "deactivate",
        "assign",
        "transfer",
        "remove",
    ],
)
@pytest.mark.parametrize(
    "failure",
    [
        "before_audit",
        "after_audit",
        "database_trigger",
    ],
)
def test_atomic_failure(
    environment,
    operation,
    failure,
    monkeypatch,
):

    c, _, _, _ = environment

    perform = prepare_operation(
        environment, operation
    )

    before = snapshot(c)

    original = engine.write_department_event

    def injected(*args, **kwargs):

        if failure == "after_audit":
            original(*args, **kwargs)

        raise RuntimeError(
            "Injected department audit failure"
        )

    if failure == "database_trigger":

        c.execute(
            """
            CREATE TRIGGER test_department_audit_failure
            BEFORE INSERT ON audit_logs
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Injected audit failure'
                );
            END
            """
        )

    else:

        monkeypatch.setattr(
            engine,
            "write_department_event",
            injected,
        )

    with pytest.raises(Exception):
        perform()

    assert snapshot(c) == before

    assert c.in_transaction

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize(
    "operation",
    [
        "create",
        "edit",
        "activate",
        "deactivate",
        "assign",
        "transfer",
        "remove",
    ],
)
def test_outer_rollback(
    environment,
    operation,
):

    c, _, _, _ = environment

    perform = prepare_operation(
        environment, operation
    )

    before = snapshot(c)

    c.execute(
        "SAVEPOINT department_outer_test"
    )

    perform()

    assert snapshot(c) != before

    c.execute(
        "ROLLBACK TO department_outer_test"
    )

    c.execute(
        "RELEASE department_outer_test"
    )

    assert snapshot(c) == before


def test_idempotent_membership(environment):

    c, admin, limited, first = environment

    engine.change_audited_membership(
        c, admin, limited, first
    )

    before = snapshot(c)

    engine.change_audited_membership(
        c, admin, limited, first
    )

    assert snapshot(c) == before

    engine.change_audited_membership(
        c, admin, limited, None
    )

    before = snapshot(c)

    engine.change_audited_membership(
        c, admin, limited, None
    )

    assert snapshot(c) == before


def test_idempotent_status(environment):

    c, admin, _, first = environment

    before = snapshot(c)

    engine.set_audited_department_status(
        c, admin, first, True
    )

    assert snapshot(c) == before


@pytest.mark.parametrize(
    "operation",
    ["create", "edit", "status", "membership"],
)
def test_non_admin_rejected(
    environment,
    operation,
):

    c, admin, limited, first = environment

    before = snapshot(c)

    with pytest.raises(Exception):

        if operation == "create":

            engine.create_audited_department(
                c, limited, "Forbidden"
            )

        elif operation == "edit":

            engine.edit_audited_department(
                c,
                limited,
                first,
                name="Forbidden",
            )

        elif operation == "status":

            engine.set_audited_department_status(
                c, limited, first, False
            )

        else:

            engine.change_audited_membership(
                c, limited, limited, first
            )

    assert snapshot(c) == before


def test_inactive_department_assignment(
    environment,
):

    c, admin, limited, first = environment

    engine.set_audited_department_status(
        c, admin, first, False
    )

    before = snapshot(c)

    with pytest.raises(Exception):

        engine.change_audited_membership(
            c, admin, limited, first
        )

    assert snapshot(c) == before
