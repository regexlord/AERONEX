from datetime import datetime, timezone, timedelta

import pytest

from backend.database.provider import sqlite3
from backend.permissions.model import (
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
    PermissionRule,
)
from backend.permissions.department_repository import (
    install_department_schema,
    insert_department,
)
from backend.permissions.department_association import (
    install_department_association_schema,
)
from backend.permissions.permission_renewal import (
    install_renewal_permission_schema,
)
from backend.permissions.individual_permission_repository import (
    grant_individual_permission,
)
from backend.permissions.department_permission_repository import (
    grant_department_permission,
)
from backend.permissions.record_identity import (
    install_record_identity_protection,
)
from backend.permissions.branch_identity import (
    BranchIdentityError,
    branch_identity_state,
)
from backend.permissions.branch_binding import (
    install_branch_binding_schema,
    load_branch_binding,
    binding_table,
)
from backend.permissions.permission_lifecycle import (
    table_names,
    revoke_permission,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
LIMITED = "22345678-1234-4234-8234-123456789abc"

NOW = datetime(2026,1,1,tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=1)


@pytest.fixture(params=[False,True])
def environment(request):
    c = sqlite3.connect(":memory:")
    c.execute("PRAGMA foreign_keys=ON")
    c.execute(
        "PRAGMA recursive_triggers="
        + ("ON" if request.param else "OFF")
    )

    c.execute(
        "CREATE TABLE users("
        "user_id TEXT NOT NULL UNIQUE,"
        "role TEXT NOT NULL,digest TEXT NOT NULL)"
    )

    c.executemany(
        "INSERT INTO users VALUES (?,?,?)",
        [(ADMIN,"01","active"),(LIMITED,"03","active")],
    )

    c.execute(
        "CREATE TABLE records("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "code TEXT NOT NULL,kind TEXT NOT NULL)"
    )

    c.execute(
        "INSERT INTO records VALUES (1,'ROOT-01','topic')"
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    install_department_schema(c)
    install_department_association_schema(c)

    department = insert_department(
        c,ADMIN,"Engineering",now=NOW
    )

    install_record_identity_protection(c)
    install_renewal_permission_schema(c)
    install_branch_binding_schema(c)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    try:
        yield c,department.department_id
    finally:
        c.close()


@pytest.fixture(params=list(PermissionOrigin))
def origin(request):
    return request.param


@pytest.fixture(params=list(PermissionEffect))
def effect(request):
    return request.param


def grant(
    environment,origin,effect,
    *,now=NOW,expires_at=None,
    scope=PermissionScope.BRANCH,
    target="ROOT-01",
):
    c,department_id = environment

    rule = PermissionRule(
        scope,target,effect,origin
    )

    if origin is PermissionOrigin.INDIVIDUAL:
        result = grant_individual_permission(
            c,ADMIN,LIMITED,rule,
            reason="Approved permission",
            now=now,expires_at=expires_at,
        )
        return result.permission_id

    return grant_department_permission(
        c,ADMIN,department_id,rule,
        reason="Approved permission",
        now=now,expires_at=expires_at,
    )


def test_binding_created(environment,origin,effect):
    c,_ = environment
    permission_id = grant(environment,origin,effect)

    identity = load_branch_binding(
        c,origin,permission_id
    )

    assert identity.record_id == 1
    assert identity.code == "ROOT-01"


def test_same_identity_overlap_rejected(
    environment,origin,effect
):
    grant(environment,origin,effect)

    with pytest.raises(sqlite3.IntegrityError):
        grant(environment,origin,effect,now=LATER)


def test_new_identity_can_receive_permission(
    environment,origin,effect
):
    c,_ = environment

    old_id = grant(environment,origin,effect)
    old = load_branch_binding(c,origin,old_id)

    c.execute("DELETE FROM records WHERE id=1")
    new_record = c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    ).lastrowid

    new_id = grant(
        environment,origin,effect,now=LATER
    )

    new = load_branch_binding(c,origin,new_id)

    assert old_id != new_id
    assert old.record_id != new.record_id
    assert new.record_id == new_record

    assert branch_identity_state(c,old) == "RETIRED"
    assert branch_identity_state(c,new) == "ACTIVE"

    assert load_branch_binding(c,origin,old_id) == old


def test_expiration_renewal(environment,origin,effect):
    c,_ = environment

    old = grant(
        environment,origin,effect,expires_at=LATER
    )

    new = grant(
        environment,origin,effect,now=LATER
    )

    assert old != new

    assert load_branch_binding(
        c,origin,old
    ) == load_branch_binding(c,origin,new)


def test_revocation_renewal(environment,origin,effect):
    c,_ = environment

    old = grant(environment,origin,effect)

    revoke_permission(
        c,ADMIN,origin,old,
        reason="Permission withdrawn",
        now=LATER,
    )

    new = grant(
        environment,origin,effect,now=LATER
    )

    assert new != old


def test_allow_deny_coexist(environment,origin):
    c,_ = environment

    allow = grant(
        environment,origin,PermissionEffect.ALLOW
    )

    deny = grant(
        environment,origin,PermissionEffect.DENY
    )

    assert allow != deny

    assert load_branch_binding(
        c,origin,allow
    ) == load_branch_binding(c,origin,deny)


@pytest.mark.parametrize(
    "operation",["UPDATE","DELETE","REPLACE","IGNORE"]
)
def test_binding_immutability(
    environment,origin,operation
):
    c,_ = environment

    permission_id = grant(
        environment,origin,PermissionEffect.ALLOW
    )

    table = binding_table(origin)

    statements = {
        "UPDATE": f"UPDATE {table} SET record_id=1",
        "DELETE": f"DELETE FROM {table}",
        "REPLACE": (
            f"INSERT OR REPLACE INTO {table} VALUES (?,1)"
        ),
        "IGNORE": (
            f"INSERT OR IGNORE INTO {table} VALUES (?,1)"
        ),
    }

    params = (
        (permission_id,)
        if operation in ("REPLACE","IGNORE")
        else ()
    )

    with pytest.raises(sqlite3.IntegrityError):
        c.execute(statements[operation],params)

    assert load_branch_binding(
        c,origin,permission_id
    ).record_id == 1


def test_missing_branch_rejected(environment,origin):
    c,_ = environment

    c.execute("DELETE FROM records WHERE id=1")

    with pytest.raises((RuntimeError, sqlite3.IntegrityError)):
        grant(
            environment,origin,PermissionEffect.ALLOW
        )


def test_ambiguous_branch_rejected(environment,origin):
    c,_ = environment

    c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    )

    with pytest.raises(sqlite3.IntegrityError):
        grant(
            environment,origin,PermissionEffect.ALLOW
        )


def test_category_renewal_preserved(environment,origin):
    c,_ = environment

    args = dict(
        scope=PermissionScope.CATEGORY,
        target="document",
    )

    permission_id = grant(
        environment,origin,PermissionEffect.ALLOW,
        **args,
    )

    with pytest.raises(sqlite3.IntegrityError):
        grant(
            environment,origin,PermissionEffect.ALLOW,
            now=LATER,**args,
        )

    with pytest.raises(BranchIdentityError):
        load_branch_binding(c,origin,permission_id)


def test_record_renewal_preserved(environment,origin):
    args = dict(
        scope=PermissionScope.RECORD,target="1"
    )

    grant(
        environment,origin,PermissionEffect.ALLOW,
        **args,
    )

    with pytest.raises(sqlite3.IntegrityError):
        grant(
            environment,origin,PermissionEffect.ALLOW,
            now=LATER,**args,
        )


def test_binding_rollback(environment,origin):
    c,_ = environment

    permission_id = grant(
        environment,origin,PermissionEffect.ALLOW
    )

    c.rollback()
    c.execute("BEGIN")

    parent,_ = table_names(origin)
    binding = binding_table(origin)

    assert c.execute(
        f"SELECT COUNT(*) FROM {parent}"
    ).fetchone()[0] == 0

    assert c.execute(
        f"SELECT COUNT(*) FROM {binding}"
    ).fetchone()[0] == 0

    with pytest.raises(BranchIdentityError):
        load_branch_binding(c,origin,permission_id)


def test_database_integrity(environment):
    c,_ = environment

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
