import sys
from pathlib import Path
from datetime import timedelta

import pytest

# Reuse the already verified isolated V2 test environment.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_active_permission_loader_v2 import (
    environment,
    grant,
    ADMIN,
    LIMITED,
    VIEWER,
    OTHER,
    DISABLED,
    MISSING,
    NOW,
    LATER,
    AFTER,
    Origin,
    Scope,
    Effect,
)

from backend.permissions.database_authorization_v2 import (
    authorize_record_v2,
)
from backend.permissions.permission_lifecycle import (
    revoke_permission,
    table_names,
)
from backend.permissions.department_association import (
    assign_user_department,
)
from backend.permissions.department_repository import (
    change_department_status,
)

pytestmark = pytest.mark.security


def allowed(env, now=NOW, user=LIMITED, record_id=42):
    return authorize_record_v2(
        env[0],user,record_id,now=now
    )


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("scope",list(Scope))
def test_valid_grant(environment,origin,scope):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    assert allowed(environment) is False

    grant(environment,origin,scope=scope)

    assert allowed(environment) is True


@pytest.mark.parametrize("origin",list(Origin))
def test_expiration(environment,origin):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(
        environment,origin,
        expires_at=LATER,
    )

    assert allowed(
        environment,
        LATER-timedelta(microseconds=1),
    ) is True

    assert allowed(environment,LATER) is False
    assert allowed(environment,AFTER) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_revocation(environment,origin):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    permission_id = grant(environment,origin)

    assert allowed(environment) is True

    revoke_permission(
        c,ADMIN,origin,permission_id,
        reason="Access withdrawn",now=LATER,
    )

    assert allowed(environment,LATER) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_renewal(environment,origin):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    old = grant(
        environment,origin,
        expires_at=LATER,
    )

    assert allowed(environment,LATER) is False

    new = grant(
        environment,origin,now=LATER
    )

    assert new>old
    assert allowed(environment,LATER) is True


@pytest.mark.parametrize("allow_origin",list(Origin))
@pytest.mark.parametrize("deny_origin",list(Origin))
@pytest.mark.parametrize("allow_scope",list(Scope))
@pytest.mark.parametrize("deny_scope",list(Scope))
def test_cross_scope_deny_precedence(
    environment,
    allow_origin,
    deny_origin,
    allow_scope,
    deny_scope,
):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(
        environment,allow_origin,
        effect=Effect.ALLOW,
        scope=allow_scope,
    )

    deny = grant(
        environment,deny_origin,
        effect=Effect.DENY,
        scope=deny_scope,
    )

    assert allowed(environment) is False

    revoke_permission(
        c,ADMIN,deny_origin,deny,
        reason="Restriction withdrawn",
        now=LATER,
    )

    assert allowed(environment,LATER) is True


@pytest.mark.parametrize("origin",list(Origin))
def test_pending_permission(environment,origin):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,origin,now=LATER)

    assert allowed(environment) is False
    assert allowed(environment,LATER) is True


@pytest.mark.parametrize("user",[ADMIN,VIEWER])
def test_full_access_roles(environment,user):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    assert allowed(environment,user=user) is True

    assert allowed(
        environment,user=user,record_id=999
    ) is False


@pytest.mark.parametrize(
    "user",[OTHER,DISABLED,MISSING,None,"invalid"]
)
def test_unauthorized_identity(environment,user):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.INDIVIDUAL)

    assert allowed(environment,user=user) is False


@pytest.mark.parametrize(
    "record_id",
    [0,-1,True,False,"42",42.0,None,2**63,999],
)
def test_invalid_record_identity(environment,record_id):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    assert allowed(
        environment,user=ADMIN,record_id=record_id
    ) is False


@pytest.mark.parametrize(
    "kind,code",
    [
        ("unknown","ROOT-01-02"),
        ("document",""),
        ("document"," ROOT-01-02"),
        ("document","ROOT-01-02 "),
    ],
)
def test_invalid_record_data(environment,kind,code):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "UPDATE records SET kind=?,code=? WHERE id=42",
        (kind,code),
    )

    assert allowed(environment,user=ADMIN) is False


def test_department_transfer(environment):
    c,_,second = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.DEPARTMENT)

    assert allowed(environment) is True

    assign_user_department(
        c,ADMIN,LIMITED,second
    )

    assert allowed(environment) is False


def test_department_deactivation(environment):
    c,first,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.DEPARTMENT)

    assert allowed(environment) is True

    change_department_status(
        c,ADMIN,first,False,now=LATER
    )

    assert allowed(environment,LATER) is False


def test_disabled_user(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.INDIVIDUAL)

    assert allowed(environment) is True

    c.execute(
        "UPDATE users SET digest='!disabled' "
        "WHERE user_id=?",
        (LIMITED,),
    )

    assert allowed(environment) is False


def test_invalid_role(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.INDIVIDUAL)

    c.execute(
        "UPDATE users SET role='99' WHERE user_id=?",
        (LIMITED,),
    )

    assert allowed(environment) is False


def test_legacy_grant_cannot_restore_access(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "INSERT INTO user_permissions VALUES (?,?,?)",
        (LIMITED,"record","42"),
    )

    permission_id = grant(
        environment,Origin.INDIVIDUAL
    )

    revoke_permission(
        c,ADMIN,Origin.INDIVIDUAL,permission_id,
        reason="Access withdrawn",now=LATER,
    )

    assert allowed(environment,LATER) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_corrupt_deny_fails_closed(environment,origin):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.INDIVIDUAL)

    deny = grant(
        environment,origin,effect=Effect.DENY
    )

    _,revocations = table_names(origin)

    c.execute(
        f"INSERT INTO {revocations} VALUES (?,?,?,?)",
        (deny,ADMIN,"invalid","Corrupt fixture"),
    )

    assert allowed(environment) is False


def test_missing_schema(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "DROP TABLE individual_permission_revocations"
    )

    assert allowed(environment) is False
    assert allowed(environment,user=ADMIN) is False


def test_transaction_required(environment):
    assert allowed(environment,user=ADMIN) is False


def test_foreign_keys_required(environment):
    c,_,_ = environment

    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN")

    assert allowed(environment,user=ADMIN) is False


def test_read_only_authorization(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.INDIVIDUAL)
    c.commit()

    c.execute("PRAGMA query_only=ON")
    c.execute("BEGIN")

    changes = c.total_changes

    assert allowed(environment) is True
    assert c.total_changes==changes


def test_revocation_next_transaction(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    permission_id = grant(
        environment,Origin.INDIVIDUAL
    )

    c.commit()
    c.execute("BEGIN")

    assert allowed(environment) is True

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    revoke_permission(
        c,ADMIN,Origin.INDIVIDUAL,permission_id,
        reason="Access withdrawn",now=LATER,
    )

    c.commit()
    c.execute("BEGIN")

    assert allowed(environment,LATER) is False


def test_revocation_rollback(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    permission_id = grant(
        environment,Origin.INDIVIDUAL
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    revoke_permission(
        c,ADMIN,Origin.INDIVIDUAL,permission_id,
        reason="Rollback fixture",now=LATER,
    )

    assert allowed(environment,LATER) is False

    c.rollback()
    c.execute("BEGIN")

    assert allowed(environment,LATER) is True


def test_resolver_exception(environment,monkeypatch):
    import backend.permissions.database_authorization_v2 as module

    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.INDIVIDUAL)

    def fail(*args,**kwargs):
        raise RuntimeError("Injected resolver failure")

    monkeypatch.setattr(
        module,"evaluate_permission_rules",fail
    )

    assert allowed(environment) is False


def test_database_integrity(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    for origin in Origin:
        grant(environment,origin)

    assert allowed(environment) is True

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]=="ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()==[]
