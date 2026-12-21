from datetime import datetime, timedelta, timezone

import pytest

from backend.database.provider import sqlite3
from backend.permissions.model import (
    PermissionRule,
    PermissionScope as Scope,
    PermissionEffect as Effect,
    PermissionOrigin as Origin,
)
from backend.permissions.department_repository import (
    install_department_schema,
    insert_department,
    DepartmentPersistenceError,
)
from backend.permissions.permission_lifecycle import (
    revoke_permission,
    load_permission_metadata,
    table_names,
    PermissionLifecycleError,
)
from backend.permissions.permission_metadata import (
    PermissionStatus,
    permission_status,
)
from backend.permissions.permission_renewal import (
    install_renewal_permission_schema,
    grant_permission_with_renewal,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
LIMITED = "22345678-1234-4234-8234-123456789abc"
VIEWER = "32345678-1234-4234-8234-123456789abc"

NOW = datetime(2026,1,1,tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=1)
AFTER = LATER + timedelta(hours=1)


@pytest.fixture
def environment():
    c = sqlite3.connect(":memory:")

    try:
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA recursive_triggers=OFF")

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
                (VIEWER,"02","active"),
            ],
        )

        c.execute('''
            CREATE TABLE records (
                id INTEGER PRIMARY KEY,
                code TEXT NOT NULL,
                kind TEXT NOT NULL
            )
        ''')

        c.executemany(
            "INSERT INTO records VALUES (?,?,?)",
            [
                (1,"ROOT-01","topic"),
                (42,"ROOT-01-02","document"),
            ],
        )

        c.commit()
        c.execute("BEGIN IMMEDIATE")

        install_department_schema(c)

        department = insert_department(
            c,ADMIN,"Engineering",now=NOW
        )

        install_renewal_permission_schema(c)

        c.commit()

        yield c, department.department_id

    finally:
        c.close()


def subject(environment, origin):
    return (
        LIMITED
        if origin is Origin.INDIVIDUAL
        else environment[1]
    )


def grant(
    environment,
    origin,
    *,
    effect=Effect.ALLOW,
    scope=Scope.RECORD,
    now=NOW,
    expires_at=None,
    actor=ADMIN,
    reason="Approved access",
    target=None,
):
    c,_ = environment

    targets = {
        Scope.CATEGORY:"document",
        Scope.BRANCH:"ROOT-01",
        Scope.RECORD:"42",
    }

    rule = PermissionRule(
        scope,
        targets[scope] if target is None else target,
        effect,
        origin,
    )

    result = grant_permission_with_renewal(
        c,actor,subject(environment,origin),rule,
        reason=reason,
        expires_at=expires_at,
        now=now,
    )

    return (
        result.permission_id
        if origin is Origin.INDIVIDUAL
        else result
    )


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
@pytest.mark.parametrize("scope",list(Scope))
def test_expiration_renewal(
    environment,origin,effect,scope
):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    old = grant(
        environment,origin,effect=effect,scope=scope,
        expires_at=LATER,
    )

    new = grant(
        environment,origin,effect=effect,scope=scope,
        now=LATER,
    )

    assert new>old

    old_metadata = load_permission_metadata(
        c,origin,old
    )

    new_metadata = load_permission_metadata(
        c,origin,new
    )

    assert permission_status(
        old_metadata,now=LATER
    ) is PermissionStatus.EXPIRED

    assert permission_status(
        new_metadata,now=LATER
    ) is PermissionStatus.ACTIVE

    assert old_metadata.expires_at==LATER
    assert new_metadata.created_at==LATER


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
@pytest.mark.parametrize("scope",list(Scope))
def test_revocation_renewal(
    environment,origin,effect,scope
):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    old = grant(
        environment,origin,effect=effect,scope=scope
    )

    revoke_permission(
        c,ADMIN,origin,old,
        reason="Previous permission withdrawn",
        now=LATER,
    )

    new = grant(
        environment,origin,effect=effect,scope=scope,
        now=LATER,
    )

    assert new>old

    old_metadata = load_permission_metadata(
        c,origin,old
    )

    assert old_metadata.revoked_at==LATER

    assert permission_status(
        old_metadata,now=AFTER
    ) is PermissionStatus.REVOKED

    assert permission_status(
        load_permission_metadata(c,origin,new),
        now=AFTER,
    ) is PermissionStatus.ACTIVE


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_active_duplicate_rejected(
    environment,origin,effect
):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,origin,effect=effect)

    with pytest.raises(PermissionLifecycleError):
        grant(
            environment,origin,effect=effect,now=LATER
        )


@pytest.mark.parametrize("origin",list(Origin))
def test_pending_duplicate_rejected(
    environment,origin
):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,origin,now=LATER)

    with pytest.raises(PermissionLifecycleError):
        grant(environment,origin,now=NOW)


@pytest.mark.parametrize("origin",list(Origin))
def test_microsecond_boundary(environment,origin):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,origin,expires_at=LATER)

    with pytest.raises(PermissionLifecycleError):
        grant(
            environment,origin,
            now=LATER-timedelta(microseconds=1),
        )

    grant(environment,origin,now=LATER)


@pytest.mark.parametrize("origin",list(Origin))
def test_allow_deny_coexistence(environment,origin):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    allow = grant(environment,origin,effect=Effect.ALLOW)
    deny = grant(environment,origin,effect=Effect.DENY)

    assert allow!=deny


@pytest.mark.parametrize("origin",list(Origin))
def test_nonadmin_renewal_rejected(environment,origin):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,origin,expires_at=LATER)

    with pytest.raises(DepartmentPersistenceError):
        grant(
            environment,origin,
            now=LATER,actor=VIEWER,
        )


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("target",["999","042","0"])
def test_invalid_target_rejected(
    environment,origin,target
):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        (ValueError,DepartmentPersistenceError)
    ):
        grant(environment,origin,target=target)


@pytest.mark.parametrize("origin",list(Origin))
def test_history_unchanged(environment,origin):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    old = grant(environment,origin,expires_at=LATER)
    parent,_ = table_names(origin)

    before = c.execute(
        f"SELECT * FROM {parent} WHERE id=?",(old,)
    ).fetchone()

    grant(environment,origin,now=LATER)

    assert c.execute(
        f"SELECT * FROM {parent} WHERE id=?",(old,)
    ).fetchone()==before


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize(
    "operation",["UPDATE","DELETE","REPLACE"]
)
def test_history_protection(
    environment,origin,operation
):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    old = grant(environment,origin,expires_at=LATER)
    grant(environment,origin,now=LATER)

    parent,_ = table_names(origin)

    with pytest.raises(sqlite3.IntegrityError):
        if operation=="UPDATE":
            c.execute(
                f"UPDATE {parent} SET reason='Changed' "
                "WHERE id=?",(old,)
            )

        elif operation=="DELETE":
            c.execute(
                f"DELETE FROM {parent} WHERE id=?",(old,)
            )

        else:
            c.execute(
                f"INSERT OR REPLACE INTO {parent} "
                f"SELECT * FROM {parent} WHERE id=?",
                (old,),
            )


@pytest.mark.parametrize("origin",list(Origin))
def test_direct_sql_overlap_rejected(
    environment,origin
):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    old = grant(environment,origin)
    parent,_ = table_names(origin)

    subject_column = (
        "user_id"
        if origin is Origin.INDIVIDUAL
        else "department_id"
    )

    columns = (
        f"{subject_column},scope,target,effect,"
        "description,reason,granted_by,created_at,expires_at"
    )

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            f"INSERT INTO {parent} ({columns}) "
            f"SELECT {columns} FROM {parent} WHERE id=?",
            (old,),
        )


@pytest.mark.parametrize("origin",list(Origin))
def test_renewal_rollback(environment,origin):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    old = grant(environment,origin,expires_at=LATER)
    c.commit()

    c.execute("BEGIN IMMEDIATE")
    grant(environment,origin,now=LATER)
    c.rollback()

    parent,_ = table_names(origin)

    assert c.execute(
        f"SELECT id FROM {parent}"
    ).fetchall()==[(old,)]


@pytest.mark.parametrize("origin",list(Origin))
def test_corrupt_revocation_blocks_renewal(
    environment,origin
):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    old = grant(environment,origin)
    _,revocations = table_names(origin)

    c.execute(
        f"INSERT INTO {revocations} VALUES (?,?,?,?)",
        (old,ADMIN,"invalid","Corrupt fixture"),
    )

    with pytest.raises(PermissionLifecycleError):
        grant(environment,origin,now=LATER)


@pytest.mark.parametrize("origin",list(Origin))
def test_multiple_renewal_cycles(environment,origin):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    ids = []

    for hour in range(5):
        current = NOW+timedelta(hours=hour)

        ids.append(
            grant(
                environment,origin,
                now=current,
                expires_at=current+timedelta(hours=1),
            )
        )

    assert len(set(ids))==5
    assert ids==sorted(ids)


def test_schema_installation_requires_transaction(
    environment
):
    c,_ = environment

    with pytest.raises(DepartmentPersistenceError):
        install_renewal_permission_schema(c)


def test_database_integrity(environment):
    c,_ = environment
    c.execute("BEGIN IMMEDIATE")

    for origin in Origin:
        old = grant(environment,origin)

        revoke_permission(
            c,ADMIN,origin,old,
            reason="Renewal approved",now=LATER,
        )

        grant(environment,origin,now=LATER)

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]=="ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()==[]
