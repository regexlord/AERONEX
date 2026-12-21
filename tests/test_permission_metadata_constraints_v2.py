from datetime import datetime, timezone, timedelta

import pytest

from backend.database.provider import sqlite3
from backend.permissions.department_repository import (
    install_department_schema,
    insert_department,
    edit_department,
    DepartmentPersistenceError,
)
from backend.permissions.department_constraints import (
    install_department_constraints,
)
from backend.permissions.permission_renewal import (
    install_renewal_permission_schema,
    grant_permission_with_renewal,
)
from backend.permissions.permission_lifecycle import (
    revoke_permission,
    table_names,
)
from backend.permissions.model import (
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
    PermissionRule,
)
from backend.permissions.metadata_constraints import (
    install_metadata_constraints,
    verify_existing_metadata,
    valid_timestamp_sql,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
LIMITED = "22345678-1234-4234-8234-123456789abc"

NOW = datetime(2026,1,1,tzinfo=timezone.utc)
STAMP = NOW.isoformat(timespec="microseconds")

INVALID_TIMESTAMPS = [
    "",
    "invalid",
    "2026-01-01",
    "2026-01-01 00:00:00.000000+00:00",
    "2026-01-01T00:00:00+00:00",
    "2026-01-01T00:00:00.000000Z",
    "2026-01-01T00:00:00.000000+03:00",
    "2026-01-01T00:00:00.000000-00:00",
    "2026-01-01T00:00:00.00000+00:00",
    "2026-01-01T00:00:00.0000000+00:00",
    "2026-02-29T00:00:00.000000+00:00",
    "1900-02-29T00:00:00.000000+00:00",
    "2026-04-31T00:00:00.000000+00:00",
    "2026-13-01T00:00:00.000000+00:00",
    "2026-00-01T00:00:00.000000+00:00",
    "2026-01-00T00:00:00.000000+00:00",
    "2026-01-32T00:00:00.000000+00:00",
    "2026-01-01T24:00:00.000000+00:00",
    "2026-01-01T00:60:00.000000+00:00",
    "2026-01-01T00:00:60.000000+00:00",
    "0000-01-01T00:00:00.000000+00:00",
    "2026-01-01T00:00:00.A00000+00:00",
    STAMP + " ",
    STAMP + chr(0),
    STAMP.encode(),
    None,
]

VALID_TIMESTAMPS = [
    STAMP,
    "0001-01-01T00:00:00.000000+00:00",
    "9999-12-31T23:59:59.999999+00:00",
    "2000-02-29T00:00:00.000000+00:00",
    "2024-02-29T00:00:00.000001+00:00",
    "2026-04-30T23:59:59.999999+00:00",
]


def setup_connection(harden=True):
    c = sqlite3.connect(":memory:")
    c.execute("PRAGMA foreign_keys=ON")

    c.execute('''
        CREATE TABLE users (
            user_id TEXT NOT NULL UNIQUE,
            role TEXT NOT NULL,
            digest TEXT NOT NULL
        )
    ''')

    c.executemany(
        "INSERT INTO users VALUES (?,?,?)",
        [
            (ADMIN,"01","active"),
            (LIMITED,"03","active"),
        ],
    )

    c.execute('''
        CREATE TABLE records (
            id INTEGER PRIMARY KEY,
            kind TEXT NOT NULL,
            code TEXT NOT NULL
        )
    ''')

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    install_department_schema(c)
    install_department_constraints(c)

    department = insert_department(
        c,ADMIN,"Engineering",now=NOW
    )

    install_renewal_permission_schema(c)

    if harden:
        install_metadata_constraints(c)

    c.commit()

    return c,department.department_id


@pytest.fixture
def environment():
    c,department_id = setup_connection()

    try:
        yield c,department_id
    finally:
        c.close()


def raw_grant(environment, origin, **changes):
    c,department_id = environment
    table,_ = table_names(origin)

    subject = (
        "user_id"
        if origin is PermissionOrigin.INDIVIDUAL
        else "department_id"
    )

    values = {
        subject: (
            LIMITED
            if origin is PermissionOrigin.INDIVIDUAL
            else department_id
        ),
        "scope":"category",
        "target":"document",
        "effect":"ALLOW",
        "description":"",
        "reason":"Approved access",
        "granted_by":ADMIN,
        "created_at":STAMP,
        "expires_at":None,
    }

    values.update(changes)

    columns = ",".join(values)
    placeholders = ",".join("?" for _ in values)

    return c.execute(
        f"INSERT INTO {table} ({columns}) "
        f"VALUES ({placeholders})",
        tuple(values.values()),
    ).lastrowid


@pytest.mark.parametrize("value",INVALID_TIMESTAMPS)
def test_timestamp_expression_rejects_invalid(value):
    c = sqlite3.connect(":memory:")

    try:
        result = c.execute(
            "SELECT COALESCE(("
            + valid_timestamp_sql("v")
            + "),0) FROM (SELECT ? AS v)",
            (value,),
        ).fetchone()[0]

        assert result==0
    finally:
        c.close()


@pytest.mark.parametrize("value",VALID_TIMESTAMPS)
def test_timestamp_expression_accepts_valid(value):
    c = sqlite3.connect(":memory:")

    try:
        result = c.execute(
            "SELECT COALESCE(("
            + valid_timestamp_sql("v")
            + "),0) FROM (SELECT ? AS v)",
            (value,),
        ).fetchone()[0]

        assert result==1
    finally:
        c.close()


@pytest.mark.parametrize("origin",list(PermissionOrigin))
@pytest.mark.parametrize("value",INVALID_TIMESTAMPS)
def test_invalid_creation(environment,origin,value):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        raw_grant(environment,origin,created_at=value)

    table,_ = table_names(origin)

    assert c.execute(
        f"SELECT COUNT(*) FROM {table}"
    ).fetchone()[0]==0


@pytest.mark.parametrize("origin",list(PermissionOrigin))
@pytest.mark.parametrize(
    "value",
    [v for v in INVALID_TIMESTAMPS if v is not None],
)
def test_invalid_expiration(environment,origin,value):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        raw_grant(environment,origin,expires_at=value)


@pytest.mark.parametrize("origin",list(PermissionOrigin))
@pytest.mark.parametrize(
    "value",
    [
        "",
        " ",
        chr(9),
        chr(10),
        chr(160),
        chr(8195),
        " padded",
        "padded ",
        "bad"+chr(0)+"text",
        "bad"+chr(13)+"text",
        "bad"+chr(127)+"text",
        "bad"+chr(133)+"text",
        "x"*2001,
        b"binary",
        None,
    ],
)
def test_invalid_reason(environment,origin,value):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        raw_grant(environment,origin,reason=value)


@pytest.mark.parametrize("origin",list(PermissionOrigin))
@pytest.mark.parametrize(
    "value",
    [
        " padded",
        "padded ",
        "bad"+chr(0)+"text",
        "bad"+chr(1)+"text",
        "x"*2001,
        b"binary",
        None,
    ],
)
def test_invalid_description(environment,origin,value):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        raw_grant(environment,origin,description=value)


@pytest.mark.parametrize("origin",list(PermissionOrigin))
def test_expiration_equal_creation(environment,origin):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        raw_grant(environment,origin,expires_at=STAMP)


@pytest.mark.parametrize("origin",list(PermissionOrigin))
def test_expiration_microsecond_boundary(environment,origin):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    expires = (
        NOW+timedelta(microseconds=1)
    ).isoformat(timespec="microseconds")

    assert raw_grant(
        environment,origin,expires_at=expires
    )>0


@pytest.mark.parametrize("origin",list(PermissionOrigin))
def test_permanent_permission(environment,origin):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    assert raw_grant(environment,origin)>0


@pytest.mark.parametrize("origin",list(PermissionOrigin))
@pytest.mark.parametrize("value",INVALID_TIMESTAMPS)
def test_invalid_revocation_time(environment,origin,value):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    permission_id = raw_grant(environment,origin)
    _,table = table_names(origin)

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            f"INSERT INTO {table} VALUES (?,?,?,?)",
            (permission_id,ADMIN,value,"Revoked"),
        )


@pytest.mark.parametrize("origin",list(PermissionOrigin))
@pytest.mark.parametrize(
    "reason",
    ["",chr(9),chr(160)," padded","bad"+chr(0),None],
)
def test_invalid_revocation_reason(environment,origin,reason):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    permission_id = raw_grant(environment,origin)
    _,table = table_names(origin)

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            f"INSERT INTO {table} VALUES (?,?,?,?)",
            (permission_id,ADMIN,STAMP,reason),
        )


@pytest.mark.parametrize("origin",list(PermissionOrigin))
def test_revocation_before_creation(environment,origin):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    permission_id = raw_grant(environment,origin)
    _,table = table_names(origin)

    earlier = (
        NOW-timedelta(microseconds=1)
    ).isoformat(timespec="microseconds")

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            f"INSERT INTO {table} VALUES (?,?,?,?)",
            (permission_id,ADMIN,earlier,"Revoked"),
        )


@pytest.mark.parametrize("origin",list(PermissionOrigin))
def test_repository_lifecycle_compatibility(environment,origin):
    c,department_id = environment
    c.execute("BEGIN IMMEDIATE")

    subject = (
        LIMITED
        if origin is PermissionOrigin.INDIVIDUAL
        else department_id
    )

    rule = PermissionRule(
        PermissionScope.CATEGORY,
        "document",
        PermissionEffect.ALLOW,
        origin,
    )

    result = grant_permission_with_renewal(
        c,ADMIN,subject,rule,
        reason="Approved access",
        description="Line one"+chr(10)+"Line two",
        now=NOW,
    )

    permission_id = (
        result.permission_id
        if origin is PermissionOrigin.INDIVIDUAL
        else result
    )

    revoke_permission(
        c,ADMIN,origin,permission_id,
        reason="Access withdrawn",
        now=NOW,
    )

    renewed = grant_permission_with_renewal(
        c,ADMIN,subject,rule,
        reason="Approved again",
        now=NOW+timedelta(microseconds=1),
    )

    renewed_id = (
        renewed.permission_id
        if origin is PermissionOrigin.INDIVIDUAL
        else renewed
    )

    assert renewed_id!=permission_id

    verify_existing_metadata(c)


@pytest.mark.parametrize("value",INVALID_TIMESTAMPS)
def test_department_timestamp_update(environment,value):
    c,department_id = environment
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            "UPDATE departments SET updated_at=? "
            "WHERE department_id=?",
            (value,department_id),
        )


def test_department_normal_update(environment):
    c,department_id = environment
    c.execute("BEGIN IMMEDIATE")

    updated = edit_department(
        c,ADMIN,department_id,
        description="Updated description",
        now=NOW+timedelta(microseconds=1),
    )

    assert updated.description=="Updated description"


def test_existing_corruption_blocks_installation():
    c,department_id = setup_connection(harden=False)

    try:
        c.execute("BEGIN IMMEDIATE")

        raw_grant(
            (c,department_id),
            PermissionOrigin.INDIVIDUAL,
            created_at="invalid",
        )

        with pytest.raises(DepartmentPersistenceError):
            install_metadata_constraints(c)

        assert c.execute(
            "SELECT COUNT(*) FROM sqlite_master "
            "WHERE type='trigger' "
            "AND name LIKE '%metadata_guard%'"
        ).fetchone()[0]==0
    finally:
        c.close()


def test_installation_requires_transaction(environment):
    c,_ = environment

    with pytest.raises(DepartmentPersistenceError):
        install_metadata_constraints(c)


def test_installation_requires_foreign_keys(environment):
    c,_ = environment
    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentPersistenceError):
        install_metadata_constraints(c)


def test_constraint_failure_preserves_transaction(environment):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        raw_grant(
            environment,
            PermissionOrigin.INDIVIDUAL,
            reason="",
        )

    assert c.in_transaction

    assert raw_grant(
        environment,PermissionOrigin.INDIVIDUAL
    )>0

    c.rollback()

    assert c.execute(
        "SELECT COUNT(*) FROM individual_permissions_v2"
    ).fetchone()[0]==0


def test_database_integrity(environment):
    c,_ = environment

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]=="ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()==[]
