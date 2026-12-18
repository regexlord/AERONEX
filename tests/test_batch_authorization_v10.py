from datetime import datetime, timezone, timedelta
from types import SimpleNamespace

import pytest

from test_migration_v5_schema import v4

from backend.database.atomic_migration_v5 import (
    prepare_atomic_v5_candidate,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

from backend.permissions.database_authorization_v7 import (
    authorize_record_v7,
)

from backend.permissions.batch_authorization_v10 import (
    authorize_records_v10,
    MAX_BATCH_SIZE,
)

from backend.permissions.permission_lifecycle import (
    table_names,
)

from backend.permissions.model import PermissionOrigin


DEPARTMENT = "00000000-0000-4000-8000-000000000001"


def stamp(value):
    return value.isoformat(timespec="microseconds")


@pytest.fixture(params=(0, 1))
def candidate(request):

    fixture = v4.__wrapped__(
        SimpleNamespace(param=request.param)
    )

    c = next(fixture)

    try:
        c.execute("DELETE FROM main.user_permissions")

        admin = c.execute(
            "SELECT user_id FROM main.users "
            "WHERE role='01' LIMIT 1"
        ).fetchone()[0]

        limited = c.execute(
            "SELECT user_id FROM main.users "
            "WHERE role='03' LIMIT 1"
        ).fetchone()[0]

        c.execute(
            "INSERT INTO main.users(name,role,salt,digest) "
            "SELECT 'v8_viewer','02',salt,digest "
            "FROM main.users WHERE user_id=?",
            (admin,),
        )

        viewer = c.execute(
            "SELECT user_id FROM main.users "
            "WHERE name='v8_viewer'"
        ).fetchone()[0]

        records = (
            (3, "ROOT-01", "topic"),
            (4, "ROOT-01", "document"),
            (5, "ROOT-02", "topic"),
            (6, "ROOT-02", "document"),
            (7, "ROOT-01-01", "topic"),
            (8, "ROOT-01-01", "image"),
            (9, "ROOT-010", "topic"),
            (10, "ROOT-010", "document"),
        )

        c.executemany(
            """
            INSERT INTO main.records
            (id,code,title,kind,platform,part,
             restricted,filename,stored)
            VALUES (?,?,?,?,?,?,?,?,?)
            """,
            (
                (
                    rid, code, f"Record {rid}", kind,
                    "", "", 0, None, None,
                )
                for rid, code, kind in records
            ),
        )

        now = datetime.now(timezone.utc)
        created = now - timedelta(days=2)

        prepare_atomic_v5_candidate(
            c,
            expected_source_schema_sha256=(
                schema_fingerprint(c)
            ),
            now=now,
        )

        c.execute(
            """
            INSERT INTO main.departments
            (department_id,name,name_key,description,
             is_active,created_by,created_at,updated_at)
            VALUES (?,?,?,?,?,?,?,?)
            """,
            (
                DEPARTMENT,
                "V8 Test",
                "v8 test",
                "",
                1,
                admin,
                stamp(created),
                stamp(created),
            ),
        )

        c.execute(
            "UPDATE main.users "
            "SET department_id=? WHERE user_id=?",
            (DEPARTMENT, limited),
        )

        yield c, admin, viewer, limited, now

    finally:
        fixture.close()


def grant(
    data,
    origin,
    scope,
    target,
    effect,
    lifecycle="ACTIVE",
):

    c, admin, viewer, limited, now = data

    created = now - timedelta(days=2)

    expires = (
        stamp(now - timedelta(days=1))
        if lifecycle == "EXPIRED"
        else None
    )

    if lifecycle == "PENDING":
        created = now + timedelta(days=1)

    parent, _ = table_names(origin)

    subject = (
        "user_id"
        if origin is PermissionOrigin.INDIVIDUAL
        else "department_id"
    )

    subject_id = (
        limited
        if origin is PermissionOrigin.INDIVIDUAL
        else DEPARTMENT
    )

    return c.execute(
        f"""
        INSERT INTO main.{parent}
        ({subject},scope,target,effect,description,
         reason,granted_by,created_at,expires_at)
        VALUES (?,?,?,?,?,?,?,?,?)
        """,
        (
            subject_id,
            scope,
            target,
            effect,
            "",
            "V8 security test",
            admin,
            stamp(created),
            expires,
        ),
    ).lastrowid


IDS = (
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
    0, -1, 99999, True, "4", None,
    4, 8,
)


def compare(data, user_id, ids=IDS, now=None):

    c, admin, viewer, limited, current = data

    now = current if now is None else now

    expected = tuple(
        authorize_record_v7(
            c,
            user_id,
            record_id,
            now=now,
        )
        for record_id in ids
    )

    actual = authorize_records_v10(
        c,
        user_id,
        ids,
        now=now,
    )

    assert actual == expected
    assert all(type(value) is bool for value in actual)

    return actual


@pytest.mark.parametrize(
    "origin",
    tuple(PermissionOrigin),
)
@pytest.mark.parametrize(
    "scope,target",
    (
        ("record", "4"),
        ("category", "document"),
        ("branch", "ROOT-01"),
    ),
)
@pytest.mark.parametrize(
    "effect",
    ("ALLOW", "DENY"),
)
@pytest.mark.parametrize(
    "lifecycle",
    ("ACTIVE", "EXPIRED", "PENDING"),
)
def test_rule_matrix(
    candidate,
    origin,
    scope,
    target,
    effect,
    lifecycle,
):

    grant(
        candidate,
        origin,
        scope,
        target,
        effect,
        lifecycle,
    )

    c, admin, viewer, limited, now = candidate

    for user in (admin, viewer, limited):
        compare(candidate, user)


@pytest.mark.parametrize(
    "deny_origin",
    tuple(PermissionOrigin),
)
@pytest.mark.parametrize(
    "deny_scope,deny_target",
    (
        ("record", "4"),
        ("category", "document"),
        ("branch", "ROOT-01"),
    ),
)
def test_deny_priority(
    candidate,
    deny_origin,
    deny_scope,
    deny_target,
):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "branch",
        "ROOT",
        "ALLOW",
    )

    grant(
        candidate,
        deny_origin,
        deny_scope,
        deny_target,
        "DENY",
    )

    assert compare(
        candidate, limited, (4,)
    ) == (False,)

    compare(candidate, limited)


def test_branch_boundary(candidate):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "branch",
        "ROOT-01",
        "ALLOW",
    )

    assert compare(
        candidate,
        limited,
        (4, 8, 10),
    ) == (True, True, False)


def test_department_revalidation(candidate):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.DEPARTMENT,
        "record",
        "4",
        "ALLOW",
    )

    assert compare(
        candidate, limited, (4,)
    ) == (True,)

    c.execute("SAVEPOINT department_change")

    try:
        c.execute(
            "UPDATE main.departments SET is_active=0 "
            "WHERE department_id=?",
            (DEPARTMENT,),
        )

        assert compare(
            candidate, limited, (4,)
        ) == (False,)

    finally:
        c.execute("ROLLBACK TO department_change")
        c.execute("RELEASE department_change")

    assert compare(
        candidate, limited, (4,)
    ) == (True,)


def test_disabled_user(candidate):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record",
        "4",
        "ALLOW",
    )

    c.execute(
        "UPDATE main.users SET digest='!disabled' "
        "WHERE user_id=?",
        (limited,),
    )

    assert compare(
        candidate, limited, (4, 4)
    ) == (False, False)


def test_default_deny(candidate):

    c, admin, viewer, limited, now = candidate

    assert compare(
        candidate, limited, (2, 4, 8)
    ) == (False, False, False)


def test_duplicate_order(candidate):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record",
        "4",
        "ALLOW",
    )

    assert compare(
        candidate, limited, (4, 6, 4, 0, 4)
    ) == (True, False, True, False, True)


def test_empty_batch(candidate):

    c, admin, viewer, limited, now = candidate

    assert authorize_records_v10(
        c, limited, (), now=now
    ) == ()


@pytest.mark.parametrize(
    "bad",
    (
        None,
        "123",
        123,
        {1, 2},
        {"id": 1},
        range(3),
    ),
)
def test_invalid_collection(candidate, bad):

    c, admin, viewer, limited, now = candidate

    with pytest.raises(ValueError):
        authorize_records_v10(
            c, limited, bad, now=now
        )


def test_batch_limit(candidate):

    c, admin, viewer, limited, now = candidate

    with pytest.raises(ValueError):
        authorize_records_v10(
            c,
            limited,
            (4,) * (MAX_BATCH_SIZE + 1),
            now=now,
        )


def test_maximum_batch(candidate):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record",
        "4",
        "ALLOW",
    )

    assert authorize_records_v10(
        c,
        limited,
        (4,) * MAX_BATCH_SIZE,
        now=now,
    ) == (True,) * MAX_BATCH_SIZE


def test_temp_shadow_rejected(candidate):

    c, admin, viewer, limited, now = candidate

    c.execute("CREATE TEMP TABLE records(id INTEGER)")

    try:
        assert authorize_records_v10(
            c, admin, (2, 4), now=now
        ) == (False, False)

    finally:
        c.execute("DROP TABLE temp.records")


def test_attached_database_rejected(candidate):

    c, admin, viewer, limited, now = candidate

    c.execute("ATTACH DATABASE ':memory:' AS extra")

    try:
        assert authorize_records_v10(
            c, admin, (2, 4), now=now
        ) == (False, False)

    finally:
        c.execute("DETACH DATABASE extra")


def test_check_bypass_rejected(candidate):

    c, admin, viewer, limited, now = candidate

    c.execute("PRAGMA ignore_check_constraints=ON")

    try:
        assert authorize_records_v10(
            c, admin, (2, 4), now=now
        ) == (False, False)

    finally:
        c.execute("PRAGMA ignore_check_constraints=OFF")


def test_transaction_required(candidate):

    c, admin, viewer, limited, now = candidate

    c.rollback()

    assert not c.in_transaction

    assert authorize_records_v10(
        c, admin, (2, 4), now=now
    ) == (False, False)


@pytest.mark.parametrize(
    "origin",
    tuple(PermissionOrigin),
)
@pytest.mark.parametrize(
    "lifecycle",
    ("ACTIVE", "EXPIRED"),
)
def test_unrelated_corruption(
    candidate,
    origin,
    lifecycle,
):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record",
        "2",
        "ALLOW",
    )

    permission_id = grant(
        candidate,
        origin,
        "record",
        "4",
        "DENY",
        lifecycle,
    )

    assert compare(
        candidate, limited, (2,)
    ) == (True,)

    parent, _ = table_names(origin)

    original_schema = schema_fingerprint(c)

    assert all(
        row[1] in ("main", "temp") and row[2] == ""
        for row in c.execute("PRAGMA database_list")
    )

    c.execute("SAVEPOINT corruption_test")

    try:
        triggers = c.execute(
            "SELECT name,sql FROM main.sqlite_master "
            "WHERE type='trigger' AND tbl_name=?",
            (parent,),
        ).fetchall()

        assert triggers

        for name, sql in triggers:

            quoted = '"' + name.replace('"', '""') + '"'

            c.execute(
                "DROP TRIGGER main." + quoted
            )

        c.execute("PRAGMA ignore_check_constraints=ON")

        try:
            c.execute(
                f"UPDATE main.{parent} "
                "SET reason='' WHERE id=?",
                (permission_id,),
            )

        finally:
            c.execute(
                "PRAGMA ignore_check_constraints=OFF"
            )

        for name, sql in triggers:
            c.execute(sql)

        assert schema_fingerprint(c) == original_schema

        assert authorize_record_v7(
            c, limited, 2, now=now
        ) is False

        assert authorize_records_v10(
            c, limited, (2, 4), now=now
        ) == (False, False)

    finally:
        c.execute("PRAGMA ignore_check_constraints=OFF")
        c.execute("ROLLBACK TO corruption_test")
        c.execute("RELEASE corruption_test")

    assert compare(
        candidate, limited, (2,)
    ) == (True,)

    assert schema_fingerprint(c) == original_schema


@pytest.mark.parametrize(
    "user_id",
    (
        None,
        "",
        "unknown-user",
        "00000000-0000-4000-8000-000000000099",
    ),
)
def test_unknown_identity(candidate, user_id):

    c, admin, viewer, limited, now = candidate

    assert authorize_records_v10(
        c, user_id, (2, 4), now=now
    ) == (False, False)
