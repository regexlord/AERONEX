import uuid

import pytest

from backend.database.provider import sqlite3
from backend.permissions.identity_lifecycle import (
    install_user_identity_protection,
    verify_user_identity_registry,
    IdentityLifecycleError,
)
from backend.permissions.department_repository import (
    DepartmentPersistenceError,
    install_department_schema,
)
from backend.permissions.permission_renewal import (
    install_renewal_permission_schema,
    grant_permission_with_renewal,
)
from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
LIMITED = "22345678-1234-4234-8234-123456789abc"
NEW = "32345678-1234-4234-8234-123456789abc"


def setup_connection(*, install=True, recursive=False):
    c = sqlite3.connect(":memory:")
    c.execute("PRAGMA foreign_keys=ON")
    c.execute(
        "PRAGMA recursive_triggers="
        + ("ON" if recursive else "OFF")
    )

    c.execute('''
        CREATE TABLE users (
            name TEXT PRIMARY KEY NOT NULL,
            role TEXT NOT NULL,
            salt TEXT NOT NULL DEFAULT '',
            digest TEXT NOT NULL,
            user_id TEXT UNIQUE
        )
    ''')

    c.execute('''
        CREATE TRIGGER users_generate_id
        AFTER INSERT ON users
        WHEN NEW.user_id IS NULL OR NEW.user_id=''
        BEGIN
            UPDATE users SET user_id=lower(
                hex(randomblob(4)) || '-' ||
                hex(randomblob(2)) || '-4' ||
                substr(hex(randomblob(2)),2) || '-8' ||
                substr(hex(randomblob(2)),2) || '-' ||
                hex(randomblob(6))
            )
            WHERE name=NEW.name;
        END
    ''')

    c.execute('''
        CREATE TRIGGER users_protect_id
        BEFORE UPDATE OF user_id ON users
        WHEN OLD.user_id IS NOT NULL
          AND OLD.user_id!=''
          AND NEW.user_id IS NOT OLD.user_id
        BEGIN
            SELECT RAISE(ABORT,'User ID is immutable');
        END
    ''')

    c.executemany(
        "INSERT INTO users(name,role,digest,user_id) "
        "VALUES (?,?,?,?)",
        [
            ("admin","01","active",ADMIN),
            ("limited","03","active",LIMITED),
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

    if install:
        install_user_identity_protection(c)

    c.commit()
    return c


@pytest.fixture(params=[False,True])
def connection(request):
    c = setup_connection(recursive=request.param)

    try:
        yield c
    finally:
        c.close()


def add_user(c,name,identity=None,operation="INSERT"):
    return c.execute(
        f"{operation} INTO users "
        "(name,role,digest,user_id) VALUES (?,?,?,?)",
        (name,"03","active",identity),
    )


def registered(c,identity):
    return c.execute(
        "SELECT COUNT(*) FROM user_identity_registry "
        "WHERE user_id=?",
        (identity,),
    ).fetchone()[0]


def test_existing_identity_registration(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    assert registered(c,ADMIN)==1
    assert registered(c,LIMITED)==1
    assert verify_user_identity_registry(c)


@pytest.mark.parametrize("identity",[None,"",NEW])
def test_new_identity_registration(connection,identity):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    add_user(c,"new_user",identity)

    actual = c.execute(
        "SELECT user_id FROM users WHERE name='new_user'"
    ).fetchone()[0]

    assert str(uuid.UUID(actual))==actual
    assert registered(c,actual)==1
    assert verify_user_identity_registry(c)


@pytest.mark.parametrize(
    "identity",
    [
        "invalid",
        "123",
        NEW.upper(),
        "00000000-0000-0000-0000-000000000000",
        NEW+" ",
        NEW+chr(0),
        NEW.encode(),
    ],
)
def test_invalid_identity(connection,identity):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        add_user(c,"invalid_user",identity)


@pytest.mark.parametrize(
    "operation",
    ["INSERT","INSERT OR REPLACE","INSERT OR IGNORE"],
)
def test_deleted_identity_cannot_return(connection,operation):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    c.execute("DELETE FROM users WHERE name='limited'")

    assert registered(c,LIMITED)==1

    with pytest.raises(sqlite3.IntegrityError):
        add_user(c,"replacement",LIMITED,operation)

    assert c.execute(
        "SELECT COUNT(*) FROM users WHERE user_id=?",
        (LIMITED,),
    ).fetchone()[0]==0


def test_deleted_username_can_return_with_new_identity(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    c.execute("DELETE FROM users WHERE name='limited'")
    add_user(c,"limited")

    actual = c.execute(
        "SELECT user_id FROM users WHERE name='limited'"
    ).fetchone()[0]

    assert actual!=LIMITED
    assert registered(c,LIMITED)==1
    assert registered(c,actual)==1


@pytest.mark.parametrize(
    "operation",
    ["INSERT","INSERT OR REPLACE","INSERT OR IGNORE"],
)
@pytest.mark.parametrize("name",["limited","LIMITED"])
def test_username_collision(connection,operation,name):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        add_user(c,name,NEW,operation)

    assert registered(c,NEW)==0


@pytest.mark.parametrize(
    "operation",
    ["UPDATE","UPDATE OR REPLACE","UPDATE OR IGNORE"],
)
def test_rename_collision(connection,operation):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            f"{operation} users SET name='admin' "
            "WHERE name='limited'"
        )

    assert c.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]==2


@pytest.mark.parametrize(
    "operation",
    ["UPDATE","UPDATE OR REPLACE","UPDATE OR IGNORE"],
)
@pytest.mark.parametrize("identity",[None,"",NEW,ADMIN])
def test_identity_update_rejected(connection,operation,identity):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            f"{operation} users SET user_id=? "
            "WHERE name='limited'",
            (identity,),
        )


def test_rowid_update_rejected(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            "UPDATE users SET rowid=999 "
            "WHERE name='limited'"
        )


def test_rowid_replace_rejected(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    rowid = c.execute(
        "SELECT rowid FROM users WHERE name='limited'"
    ).fetchone()[0]

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(
            "INSERT OR REPLACE INTO users "
            "(rowid,name,role,digest,user_id) "
            "VALUES (?,?,?,?,?)",
            (rowid,"replacement","03","active",NEW),
        )


def test_normal_rename(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "UPDATE users SET name='renamed' "
        "WHERE name='limited'"
    )

    assert c.execute(
        "SELECT user_id FROM users WHERE name='renamed'"
    ).fetchone()[0]==LIMITED

    assert verify_user_identity_registry(c)


def test_deactivation_reactivation(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    for digest in ("!disabled","new_credentials"):
        c.execute(
            "UPDATE users SET digest=? WHERE name='limited'",
            (digest,),
        )

        assert registered(c,LIMITED)==1
        assert verify_user_identity_registry(c)


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM user_identity_registry",
        "UPDATE user_identity_registry SET user_id=user_id",
        "INSERT OR REPLACE INTO user_identity_registry "
        "SELECT user_id FROM users LIMIT 1",
        "INSERT OR IGNORE INTO user_identity_registry "
        "SELECT user_id FROM users LIMIT 1",
    ],
)
def test_registry_immutability(connection,statement):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(statement)

    assert verify_user_identity_registry(c)


def test_insert_rollback(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    add_user(c,"temporary",NEW)
    assert registered(c,NEW)==1

    c.rollback()

    assert registered(c,NEW)==0

    assert c.execute(
        "SELECT COUNT(*) FROM users WHERE user_id=?",
        (NEW,),
    ).fetchone()[0]==0


def test_delete_rollback(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    c.execute("DELETE FROM users WHERE name='limited'")
    assert registered(c,LIMITED)==1

    c.rollback()

    assert c.execute(
        "SELECT COUNT(*) FROM users WHERE user_id=?",
        (LIMITED,),
    ).fetchone()[0]==1


def test_permission_history_blocks_user_deletion(connection):
    c = connection
    c.execute("BEGIN IMMEDIATE")

    install_department_schema(c)
    install_renewal_permission_schema(c)

    rule = PermissionRule(
        PermissionScope.CATEGORY,
        "document",
        PermissionEffect.ALLOW,
        PermissionOrigin.INDIVIDUAL,
    )

    grant_permission_with_renewal(
        c,ADMIN,LIMITED,rule,
        reason="Approved access",
    )

    for identity in (LIMITED,ADMIN):
        with pytest.raises(sqlite3.IntegrityError):
            c.execute(
                "DELETE FROM users WHERE user_id=?",
                (identity,),
            )

    assert c.execute(
        "SELECT COUNT(*) FROM individual_permissions_v2"
    ).fetchone()[0]==1

    c.execute(
        "UPDATE users SET digest='!disabled' "
        "WHERE user_id=?",
        (LIMITED,),
    )

    assert registered(c,LIMITED)==1


def test_invalid_existing_identity_blocks_installation():
    c = setup_connection(install=False)

    try:
        c.execute("BEGIN IMMEDIATE")
        add_user(c,"invalid_user","invalid")

        with pytest.raises(IdentityLifecycleError):
            install_user_identity_protection(c)

        assert c.execute(
            "SELECT COUNT(*) FROM sqlite_master "
            "WHERE name='user_identity_registry'"
        ).fetchone()[0]==0
    finally:
        c.close()


def test_missing_generator_blocks_installation():
    c = setup_connection(install=False)

    try:
        c.execute("BEGIN IMMEDIATE")
        c.execute("DROP TRIGGER users_generate_id")

        with pytest.raises(IdentityLifecycleError):
            install_user_identity_protection(c)
    finally:
        c.close()


def test_installation_requires_transaction():
    c = setup_connection(install=False)

    try:
        with pytest.raises(DepartmentPersistenceError):
            install_user_identity_protection(c)
    finally:
        c.close()


def test_installation_requires_foreign_keys():
    c = setup_connection(install=False)

    try:
        c.execute("PRAGMA foreign_keys=OFF")
        c.execute("BEGIN IMMEDIATE")

        with pytest.raises(DepartmentPersistenceError):
            install_user_identity_protection(c)
    finally:
        c.close()


def test_installation_rollback():
    c = setup_connection(install=False)

    try:
        c.execute("BEGIN IMMEDIATE")
        install_user_identity_protection(c)
        c.rollback()

        assert c.execute(
            "SELECT COUNT(*) FROM sqlite_master "
            "WHERE name='user_identity_registry'"
        ).fetchone()[0]==0
    finally:
        c.close()


def test_database_integrity(connection):
    c = connection

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]=="ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()==[]
