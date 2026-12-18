from datetime import datetime, timedelta, timezone

import pytest

from backend.database.provider import sqlite3
from backend.permissions.model import PermissionOrigin as Origin
from backend.permissions.permission_metadata import (
    PermissionStatus,
    permission_status,
)
from backend.permissions.department_repository import (
    DepartmentPersistenceError,
)
from backend.permissions.permission_lifecycle import (
    PermissionLifecycleError,
    install_permission_lifecycle_schema,
    load_permission_metadata,
    revoke_permission,
    table_names,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
VIEWER = "22345678-1234-4234-8234-123456789abc"
LIMITED = "32345678-1234-4234-8234-123456789abc"
DISABLED = "42345678-1234-4234-8234-123456789abc"
MISSING = "52345678-1234-4234-8234-123456789abc"

NOW = datetime(2026,1,1,tzinfo=timezone.utc)
REVOKED = NOW+timedelta(minutes=30)
EXPIRES = NOW+timedelta(hours=1)


@pytest.fixture
def db():
    c = sqlite3.connect(":memory:")

    try:
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA recursive_triggers=OFF")

        c.execute(
            "CREATE TABLE users ("
            "user_id TEXT NOT NULL UNIQUE,"
            "role TEXT NOT NULL,digest TEXT NOT NULL)"
        )

        c.executemany(
            "INSERT INTO users VALUES (?,?,?)",
            [
                (ADMIN,"01","active"),
                (VIEWER,"02","active"),
                (LIMITED,"03","active"),
                (DISABLED,"01","!disabled"),
            ],
        )

        # Minimal isolated parent fixtures.
        # Full repository integration follows in Part 4D.

        for origin in Origin:
            parent,_ = table_names(origin)

            c.execute(f'''
                CREATE TABLE {parent} (
                    id INTEGER PRIMARY KEY,
                    granted_by TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    description TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT
                )
            ''')

            c.executemany(f'''
                INSERT INTO {parent}
                VALUES (?,?,?,?,?,?)
            ''',[
                (
                    1,ADMIN,"Initial permission","",
                    NOW.isoformat(timespec="microseconds"),
                    None,
                ),
                (
                    2,ADMIN,"Temporary permission","",
                    NOW.isoformat(timespec="microseconds"),
                    EXPIRES.isoformat(timespec="microseconds"),
                ),
            ])

        c.commit()
        c.execute("BEGIN IMMEDIATE")
        install_permission_lifecycle_schema(c)
        c.commit()

        yield c

    finally:
        c.close()


def revoke(c,origin,permission_id=1,**kwargs):
    values = {
        "reason":"Access withdrawn",
        "now":REVOKED,
    }

    values.update(kwargs)

    return revoke_permission(
        c,ADMIN,origin,permission_id,**values
    )


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("permission_id",[1,2])
def test_revocation_roundtrip(db,origin,permission_id):
    db.execute("BEGIN IMMEDIATE")

    saved = revoke(db,origin,permission_id)

    assert saved.permission_id==permission_id
    assert saved.origin is origin
    assert saved.revoked_by==ADMIN
    assert saved.revoked_at==REVOKED
    assert saved.reason=="Access withdrawn"

    db.commit()
    db.execute("BEGIN")

    metadata = load_permission_metadata(
        db,origin,permission_id
    )

    assert metadata.revoked_at==REVOKED
    assert metadata.revoked_by==ADMIN
    assert metadata.revoke_reason=="Access withdrawn"
    assert metadata.created_at==NOW


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize(
    "offset,expected",
    [
        (-1,PermissionStatus.ACTIVE),
        (0,PermissionStatus.REVOKED),
        (1,PermissionStatus.REVOKED),
    ],
)
def test_revocation_boundary(db,origin,offset,expected):
    db.execute("BEGIN IMMEDIATE")
    revoke(db,origin)

    metadata = load_permission_metadata(db,origin,1)

    assert permission_status(
        metadata,
        now=REVOKED+timedelta(microseconds=offset),
    ) is expected


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize(
    "actor",[VIEWER,LIMITED,DISABLED,MISSING]
)
def test_nonadmin_rejected(db,origin,actor):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentPersistenceError):
        revoke_permission(
            db,actor,origin,1,
            reason="Unauthorized",now=REVOKED,
        )

    assert load_permission_metadata(
        db,origin,1
    ).revoked_at is None


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("reason",[""," ",None,True])
def test_reason_required(db,origin,reason):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(ValueError):
        revoke(db,origin,reason=reason)


@pytest.mark.parametrize("origin",list(Origin))
def test_double_revocation(db,origin):
    db.execute("BEGIN IMMEDIATE")
    revoke(db,origin)

    with pytest.raises(ValueError):
        revoke(db,origin)


@pytest.mark.parametrize("origin",list(Origin))
def test_revocation_before_creation(db,origin):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(ValueError):
        revoke(
            db,origin,
            now=NOW-timedelta(microseconds=1),
        )


@pytest.mark.parametrize("origin",list(Origin))
def test_missing_permission(db,origin):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(PermissionLifecycleError):
        revoke(db,origin,999)


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize(
    "permission_id",[0,-1,True,"1",None,2**63]
)
def test_invalid_permission_id(db,origin,permission_id):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(ValueError):
        revoke(db,origin,permission_id)


@pytest.mark.parametrize("origin",list(Origin))
def test_original_grant_unchanged(db,origin):
    db.execute("BEGIN IMMEDIATE")

    parent,_ = table_names(origin)

    before = db.execute(
        f"SELECT * FROM {parent}"
    ).fetchall()

    revoke(db,origin)

    assert db.execute(
        f"SELECT * FROM {parent}"
    ).fetchall()==before


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize(
    "operation",["UPDATE","DELETE","REPLACE"]
)
def test_revocation_history_protection(
    db,origin,operation
):
    db.execute("BEGIN IMMEDIATE")
    revoke(db,origin)

    _,table = table_names(origin)

    with pytest.raises(sqlite3.IntegrityError):
        if operation=="UPDATE":
            db.execute(
                f"UPDATE {table} SET reason='Changed'"
            )

        elif operation=="DELETE":
            db.execute(f"DELETE FROM {table}")

        else:
            db.execute(f'''
                INSERT OR REPLACE INTO {table}
                VALUES (?,?,?,?)
            ''',(
                1,ADMIN,
                REVOKED.isoformat(timespec="microseconds"),
                "Replacement",
            ))

    assert load_permission_metadata(
        db,origin,1
    ).revoke_reason=="Access withdrawn"


@pytest.mark.parametrize("origin",list(Origin))
def test_transaction_rollback(db,origin):
    db.execute("BEGIN IMMEDIATE")
    revoke(db,origin)
    db.rollback()

    db.execute("BEGIN")

    assert load_permission_metadata(
        db,origin,1
    ).revoked_at is None


@pytest.mark.parametrize("origin",list(Origin))
def test_read_only_metadata(db,origin):
    db.execute("BEGIN IMMEDIATE")
    revoke(db,origin)
    db.commit()

    db.execute("PRAGMA query_only=ON")
    db.execute("BEGIN")

    before = db.total_changes

    assert load_permission_metadata(
        db,origin,1
    ).revoked_at==REVOKED

    assert db.total_changes==before


@pytest.mark.parametrize("origin",list(Origin))
def test_write_transaction_required(db,origin):
    with pytest.raises(DepartmentPersistenceError):
        revoke(db,origin)


@pytest.mark.parametrize("origin",list(Origin))
def test_foreign_keys_required(db,origin):
    db.execute("PRAGMA foreign_keys=OFF")
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentPersistenceError):
        revoke(db,origin)


@pytest.mark.parametrize("origin",list(Origin))
def test_revocation_actor_fk(db,origin):
    db.execute("BEGIN IMMEDIATE")
    revoke(db,origin)

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "DELETE FROM users WHERE user_id=?",
            (ADMIN,),
        )


@pytest.mark.parametrize("origin",list(Origin))
def test_missing_parent_fk(db,origin):
    db.execute("BEGIN IMMEDIATE")

    _,table = table_names(origin)

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(f'''
            INSERT INTO {table}
            VALUES (?,?,?,?)
        ''',(
            999,ADMIN,
            REVOKED.isoformat(timespec="microseconds"),
            "Invalid parent",
        ))


@pytest.mark.parametrize("origin",list(Origin))
def test_direct_sql_creation_boundary(db,origin):
    db.execute("BEGIN IMMEDIATE")

    _,table = table_names(origin)

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(f'''
            INSERT INTO {table}
            VALUES (?,?,?,?)
        ''',(
            1,ADMIN,
            (NOW-timedelta(seconds=1)).isoformat(
                timespec="microseconds"
            ),
            "Invalid timestamp",
        ))


@pytest.mark.parametrize("origin",list(Origin))
def test_corrupt_revocation_rejected(db,origin):
    db.execute("BEGIN IMMEDIATE")

    _,table = table_names(origin)

    db.execute(f'''
        INSERT INTO {table}
        VALUES (?,?,?,?)
    ''',(
        1,ADMIN,"invalid","Corrupt fixture",
    ))

    with pytest.raises(PermissionLifecycleError):
        load_permission_metadata(db,origin,1)


def test_origin_isolation(db):
    db.execute("BEGIN IMMEDIATE")

    revoke(db,Origin.INDIVIDUAL)

    assert load_permission_metadata(
        db,Origin.INDIVIDUAL,1
    ).revoked_at==REVOKED

    assert load_permission_metadata(
        db,Origin.DEPARTMENT,1
    ).revoked_at is None


def test_department_grant_delete_protection(db):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "DELETE FROM department_permissions WHERE id=1"
        )


@pytest.mark.parametrize("origin",list(Origin))
def test_expired_permission_revocation(db,origin):
    db.execute("BEGIN IMMEDIATE")

    current = EXPIRES+timedelta(seconds=1)

    revoke(db,origin,2,now=current)

    metadata = load_permission_metadata(db,origin,2)

    assert metadata.expires_at==EXPIRES
    assert permission_status(
        metadata,now=current
    ) is PermissionStatus.REVOKED


def test_database_integrity(db):
    db.execute("BEGIN IMMEDIATE")

    for origin in Origin:
        revoke(db,origin)

    assert db.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]=="ok"

    assert db.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()==[]
