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
    DepartmentPersistenceError,
)
from backend.permissions.individual_permission_repository import (
    IndividualPermissionError,
    install_individual_permission_schema,
    grant_individual_permission,
    list_individual_permissions,
    validate_rule_target,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
VIEWER = "22345678-1234-4234-8234-123456789abc"
LIMITED = "32345678-1234-4234-8234-123456789abc"
DISABLED = "42345678-1234-4234-8234-123456789abc"
MISSING = "52345678-1234-4234-8234-123456789abc"
OTHER = "62345678-1234-4234-8234-123456789abc"

NOW = datetime(2026,1,1,tzinfo=timezone.utc)
LATER = NOW+timedelta(hours=1)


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
                (DISABLED,"03","!disabled"),
                (OTHER,"03","active"),
            ],
        )

        c.execute(
            "CREATE TABLE records ("
            "id INTEGER PRIMARY KEY,"
            "kind TEXT NOT NULL,code TEXT NOT NULL)"
        )

        c.executemany(
            "INSERT INTO records VALUES (?,?,?)",
            [
                (41,"topic","ROOT-01"),
                (42,"document","ROOT-01-02"),
                (43,"image","ROOT-01-03"),
            ],
        )

        c.execute(
            "CREATE TABLE user_permissions ("
            "user_id TEXT,scope TEXT,target TEXT)"
        )

        c.commit()
        c.execute("BEGIN IMMEDIATE")
        install_individual_permission_schema(c)
        c.commit()

        yield c

    finally:
        c.close()


def rule(
    scope=Scope.RECORD,
    target="42",
    effect=Effect.ALLOW,
    origin=Origin.INDIVIDUAL,
):
    return PermissionRule(scope,target,effect,origin)


def grant(c, item=None, **kwargs):
    values = {
        "reason":"Approved access",
        "description":"Engineering",
        "now":NOW,
    }
    values.update(kwargs)

    return grant_individual_permission(
        c, ADMIN, LIMITED,
        rule() if item is None else item,
        **values,
    )


@pytest.mark.parametrize("effect",list(Effect))
@pytest.mark.parametrize(
    "scope,target",
    [
        (Scope.CATEGORY,"document"),
        (Scope.BRANCH,"ROOT-01"),
        (Scope.RECORD,"42"),
    ],
)
@pytest.mark.parametrize("temporary",[True,False])
def test_permission_roundtrip(
    db,effect,scope,target,temporary
):
    db.execute("BEGIN IMMEDIATE")

    item = rule(scope,target,effect)

    saved = grant(
        db,item,
        expires_at=LATER if temporary else None,
    )

    assert saved.rule==item
    assert saved.user_id==LIMITED
    assert saved.metadata.granted_by==ADMIN
    assert saved.metadata.reason=="Approved access"
    assert saved.metadata.description=="Engineering"
    assert saved.metadata.created_at==NOW

    db.commit()
    db.execute("BEGIN")

    assert list_individual_permissions(
        db,LIMITED
    )==(saved,)


@pytest.mark.parametrize(
    "actor",
    [VIEWER,LIMITED,DISABLED,MISSING],
)
def test_nonadmin_rejected(db,actor):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentPersistenceError):
        grant_individual_permission(
            db,actor,LIMITED,rule(),
            reason="Unauthorized",now=NOW,
        )


@pytest.mark.parametrize(
    "user",
    [ADMIN,VIEWER,DISABLED,MISSING],
)
def test_invalid_recipient(db,user):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(IndividualPermissionError):
        grant_individual_permission(
            db,ADMIN,user,rule(),
            reason="Invalid recipient",now=NOW,
        )


@pytest.mark.parametrize(
    "scope,target",
    [
        (Scope.CATEGORY,"unknown"),
        (Scope.CATEGORY,"DOCUMENT"),
        (Scope.RECORD,"042"),
        (Scope.RECORD,"0"),
        (Scope.RECORD,"-1"),
        (Scope.RECORD,"42.0"),
        (Scope.RECORD,"9223372036854775808"),
        (Scope.BRANCH,"root-01"),
        (Scope.BRANCH,"ROOT--01"),
        (Scope.BRANCH,"ROOT/01"),
        (Scope.BRANCH,"ROOT-"),
    ],
)
def test_noncanonical_targets(db,scope,target):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(ValueError):
        grant(db,rule(scope,target))


@pytest.mark.parametrize(
    "scope,target",
    [
        (Scope.RECORD,"999"),
        (Scope.BRANCH,"MISSING"),
        (Scope.BRANCH,"ROOT-01-02"),
    ],
)
def test_missing_or_invalid_target(db,scope,target):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(IndividualPermissionError):
        grant(db,rule(scope,target))


def test_wrong_origin(db):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(ValueError):
        grant(db,rule(origin=Origin.DEPARTMENT))


@pytest.mark.parametrize("reason",[""," ",None,True])
def test_reason_required(db,reason):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(ValueError):
        grant(db,reason=reason)


@pytest.mark.parametrize(
    "expiration",
    [NOW,NOW-timedelta(seconds=1)],
)
def test_invalid_expiration(db,expiration):
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(ValueError):
        grant(db,expires_at=expiration)


def test_allow_deny_coexistence(db):
    db.execute("BEGIN IMMEDIATE")

    first = grant(db)
    second = grant(db,rule(effect=Effect.DENY))

    assert first.permission_id!=second.permission_id

    assert list_individual_permissions(
        db,LIMITED
    )==(first,second)


def test_duplicate_protection(db):
    db.execute("BEGIN IMMEDIATE")
    first = grant(db)

    with pytest.raises(sqlite3.IntegrityError):
        grant(db)

    assert list_individual_permissions(
        db,LIMITED
    )==(first,)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE individual_permissions_v2 SET effect='DENY'",
        "UPDATE OR REPLACE individual_permissions_v2 SET reason='Changed'",
        "UPDATE individual_permissions_v2 SET user_id=user_id",
        "DELETE FROM individual_permissions_v2",
    ],
)
def test_history_protection(db,statement):
    db.execute("BEGIN IMMEDIATE")
    first = grant(db)

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(statement)

    assert list_individual_permissions(
        db,LIMITED
    )==(first,)


@pytest.mark.parametrize("explicit_id",[True,False])
def test_replace_protection(db,explicit_id):
    db.execute("BEGIN IMMEDIATE")
    first = grant(db)

    if explicit_id:
        statement = (
            "INSERT OR REPLACE INTO individual_permissions_v2 "
            "(id,user_id,scope,target,effect,reason,"
            "granted_by,created_at) VALUES (?,?,?,?,?,?,?,?)"
        )

        values = (
            first.permission_id,OTHER,"record","43","DENY",
            "Replacement",ADMIN,NOW.isoformat(),
        )
    else:
        statement = (
            "INSERT OR REPLACE INTO individual_permissions_v2 "
            "(user_id,scope,target,effect,reason,"
            "granted_by,created_at) VALUES (?,?,?,?,?,?,?)"
        )

        values = (
            LIMITED,"record","42","ALLOW",
            "Replacement",ADMIN,NOW.isoformat(),
        )

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(statement,values)

    assert list_individual_permissions(
        db,LIMITED
    )==(first,)


@pytest.mark.parametrize("identity",[ADMIN,LIMITED])
def test_user_history_foreign_key(db,identity):
    db.execute("BEGIN IMMEDIATE")
    grant(db)

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "DELETE FROM users WHERE user_id=?",
            (identity,),
        )


def test_user_isolation(db):
    db.execute("BEGIN IMMEDIATE")
    first = grant(db)

    assert list_individual_permissions(
        db,OTHER
    )==()

    assert list_individual_permissions(
        db,LIMITED
    )==(first,)


def test_legacy_table_unchanged(db):
    db.execute("BEGIN IMMEDIATE")

    db.execute(
        "INSERT INTO user_permissions VALUES (?,?,?)",
        (LIMITED,"record","43"),
    )

    grant(db)

    assert db.execute(
        "SELECT * FROM user_permissions"
    ).fetchall()==[(LIMITED,"record","43")]


def test_rollback(db):
    db.execute("BEGIN IMMEDIATE")
    grant(db)
    db.rollback()

    db.execute("BEGIN")

    assert list_individual_permissions(
        db,LIMITED
    )==()


def test_read_only_loading(db):
    db.execute("BEGIN IMMEDIATE")
    saved = grant(db)
    db.commit()

    db.execute("PRAGMA query_only=ON")
    db.execute("BEGIN")

    before = db.total_changes

    assert list_individual_permissions(
        db,LIMITED
    )==(saved,)

    assert db.total_changes==before


def test_write_transaction_required(db):
    with pytest.raises(DepartmentPersistenceError):
        grant(db)


def test_read_transaction_required(db):
    from backend.permissions.rule_loader import (
        PermissionLoadingError,
    )

    with pytest.raises(PermissionLoadingError):
        list_individual_permissions(db,LIMITED)


def test_foreign_keys_required(db):
    db.execute("PRAGMA foreign_keys=OFF")
    db.execute("BEGIN IMMEDIATE")

    with pytest.raises(DepartmentPersistenceError):
        grant(db)


@pytest.mark.parametrize(
    "target,created_at",
    [
        ("042",NOW.isoformat()),
        ("42","invalid"),
        ("42","2026-01-01T00:00:00"),
    ],
)
def test_corrupt_rows_rejected(db,target,created_at):
    db.execute("BEGIN IMMEDIATE")

    db.execute(
        "INSERT INTO individual_permissions_v2 "
        "(user_id,scope,target,effect,reason,"
        "granted_by,created_at) VALUES (?,?,?,?,?,?,?)",
        (
            LIMITED,"record",target,"DENY",
            "Corrupt fixture",ADMIN,created_at,
        ),
    )

    with pytest.raises(IndividualPermissionError):
        list_individual_permissions(db,LIMITED)


def test_indexes(db):
    names = {
        row[1] for row in db.execute(
            "PRAGMA index_list(individual_permissions_v2)"
        )
    }

    assert {
        "idx_individual_v2_user",
        "idx_individual_v2_target",
        "idx_individual_v2_grantor",
    }<=names


def test_database_integrity(db):
    db.execute("BEGIN IMMEDIATE")
    grant(db)

    assert db.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]=="ok"

    assert db.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()==[]
