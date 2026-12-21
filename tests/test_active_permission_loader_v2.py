from datetime import datetime, timedelta, timezone

import pytest

from backend.database.provider import sqlite3
from backend.permissions.model import (
    PermissionRule,
    PermissionOrigin as Origin,
    PermissionScope as Scope,
    PermissionEffect as Effect,
)
from backend.permissions.department_repository import (
    install_department_schema,
    insert_department,
    change_department_status,
)
from backend.permissions.department_association import (
    install_department_association_schema,
    assign_user_department,
)
from backend.permissions.permission_renewal import (
    install_renewal_permission_schema,
    grant_permission_with_renewal,
)
from backend.permissions.permission_lifecycle import (
    revoke_permission,
    table_names,
)
from backend.permissions.active_rule_loader import (
    load_active_subject_rules,
    load_effective_permission_rules_v2,
)
from backend.permissions.rule_loader import (
    PermissionLoadingError,
)
from backend.permissions.resolver import (
    evaluate_permission_rules,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
LIMITED = "22345678-1234-4234-8234-123456789abc"
VIEWER = "32345678-1234-4234-8234-123456789abc"
OTHER = "42345678-1234-4234-8234-123456789abc"
DISABLED = "52345678-1234-4234-8234-123456789abc"
MISSING = "62345678-1234-4234-8234-123456789abc"

NOW = datetime(2026,1,1,tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=1)
AFTER = LATER + timedelta(hours=1)
BEFORE = NOW - timedelta(microseconds=1)

RECORD = {
    "id":42,
    "kind":"document",
    "code":"ROOT-01-02",
}


@pytest.fixture
def environment():
    c = sqlite3.connect(":memory:")

    try:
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
                (VIEWER,"02","active"),
                (OTHER,"03","active"),
                (DISABLED,"03","!disabled"),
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

        c.execute('''
            CREATE TABLE user_permissions (
                user_id TEXT,
                scope TEXT,
                target TEXT
            )
        ''')

        c.commit()
        c.execute("BEGIN IMMEDIATE")

        install_department_schema(c)
        install_department_association_schema(c)

        first = insert_department(
            c,ADMIN,"Engineering",now=NOW
        ).department_id

        second = insert_department(
            c,ADMIN,"Quality",now=NOW
        ).department_id

        assign_user_department(
            c,ADMIN,LIMITED,first
        )

        install_renewal_permission_schema(c)

        c.commit()

        yield c,first,second

    finally:
        c.close()


def grant(
    environment,
    origin,
    *,
    effect=Effect.ALLOW,
    scope=Scope.RECORD,
    now=NOW,
    expires_at=None,
    subject=None,
):
    c,first,_ = environment

    targets = {
        Scope.CATEGORY:"document",
        Scope.BRANCH:"ROOT-01",
        Scope.RECORD:"42",
    }

    if subject is None:
        subject = (
            LIMITED
            if origin is Origin.INDIVIDUAL
            else first
        )

    rule = PermissionRule(
        scope,targets[scope],effect,origin
    )

    result = grant_permission_with_renewal(
        c,ADMIN,subject,rule,
        reason="Approved permission",
        expires_at=expires_at,
        now=now,
    )

    return (
        result.permission_id
        if origin is Origin.INDIVIDUAL
        else result
    )


def loaded(environment,now=NOW,user=LIMITED):
    return load_effective_permission_rules_v2(
        environment[0],user,now=now
    )


def rules_for(result,origin):
    return (
        result.individual_rules
        if origin is Origin.INDIVIDUAL
        else result.department_rules
    )


def allowed(environment,now=NOW,user=LIMITED):
    result = loaded(environment,now,user)

    return evaluate_permission_rules(
        result.role,
        RECORD,
        result.individual_rules,
        result.department_rules,
        department_eligible=(
            result.department_id is not None
        ),
    )


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
@pytest.mark.parametrize("scope",list(Scope))
def test_active_rule_loading(
    environment,origin,effect,scope
):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(
        environment,origin,
        effect=effect,scope=scope,
    )

    rules = rules_for(
        loaded(environment),origin
    )

    assert len(rules)==1
    assert rules[0].origin is origin
    assert rules[0].effect is effect
    assert rules[0].scope is scope


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_pending_rule_excluded(
    environment,origin,effect
):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(
        environment,origin,
        effect=effect,now=LATER,
    )

    assert rules_for(
        loaded(environment,NOW),origin
    )==()

    assert len(rules_for(
        loaded(environment,LATER),origin
    ))==1


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_expiration_boundary(
    environment,origin,effect
):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(
        environment,origin,
        effect=effect,expires_at=LATER,
    )

    assert len(rules_for(
        loaded(
            environment,
            LATER-timedelta(microseconds=1),
        ),origin
    ))==1

    assert rules_for(
        loaded(environment,LATER),origin
    )==()

    assert rules_for(
        loaded(environment,AFTER),origin
    )==()


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_revocation_boundary(
    environment,origin,effect
):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    permission_id = grant(
        environment,origin,effect=effect
    )

    revoke_permission(
        c,ADMIN,origin,permission_id,
        reason="Access withdrawn",now=LATER,
    )

    assert len(rules_for(
        loaded(
            environment,
            LATER-timedelta(microseconds=1),
        ),origin
    ))==1

    assert rules_for(
        loaded(environment,LATER),origin
    )==()


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
@pytest.mark.parametrize("mode",["expired","revoked"])
def test_renewed_rule_only_once(
    environment,origin,effect,mode
):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    old = grant(
        environment,origin,effect=effect,
        expires_at=LATER if mode=="expired" else None,
    )

    if mode=="revoked":
        revoke_permission(
            c,ADMIN,origin,old,
            reason="Replaced",now=LATER,
        )

    new = grant(
        environment,origin,effect=effect,now=LATER
    )

    assert new>old

    assert len(rules_for(
        loaded(environment,AFTER),origin
    ))==1


@pytest.mark.parametrize("allow_origin",list(Origin))
@pytest.mark.parametrize("deny_origin",list(Origin))
def test_deny_precedence(
    environment,allow_origin,deny_origin
):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(
        environment,allow_origin,
        effect=Effect.ALLOW,
        scope=Scope.CATEGORY,
    )

    deny = grant(
        environment,deny_origin,
        effect=Effect.DENY,
        scope=Scope.RECORD,
    )

    assert allowed(environment) is False

    revoke_permission(
        c,ADMIN,deny_origin,deny,
        reason="Restriction removed",now=LATER,
    )

    assert allowed(environment,LATER) is True


@pytest.mark.parametrize("origin",list(Origin))
def test_revoked_allow_no_access(
    environment,origin
):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    permission_id = grant(environment,origin)

    assert allowed(environment) is True

    revoke_permission(
        c,ADMIN,origin,permission_id,
        reason="Access withdrawn",now=LATER,
    )

    assert allowed(environment,LATER) is False


def test_no_legacy_permission_fallback(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "INSERT INTO user_permissions VALUES (?,?,?)",
        (LIMITED,"record","42"),
    )

    assert loaded(environment).individual_rules==()
    assert allowed(environment) is False

    permission_id = grant(
        environment,Origin.INDIVIDUAL
    )

    revoke_permission(
        c,ADMIN,Origin.INDIVIDUAL,permission_id,
        reason="Access withdrawn",now=LATER,
    )

    assert allowed(environment,LATER) is False


def test_department_transfer(environment):
    c,first,second = environment
    c.execute("BEGIN IMMEDIATE")

    grant(
        environment,Origin.DEPARTMENT,
        subject=first,
    )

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


def test_individual_survives_department_transfer(
    environment
):
    c,_,second = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.INDIVIDUAL)

    assign_user_department(
        c,ADMIN,LIMITED,second
    )

    assert allowed(environment) is True


@pytest.mark.parametrize("origin",list(Origin))
def test_subject_isolation(environment,origin):
    c,_,second = environment
    c.execute("BEGIN IMMEDIATE")

    grant(
        environment,origin,
        subject=(
            OTHER
            if origin is Origin.INDIVIDUAL
            else second
        ),
    )

    assert allowed(environment) is False


@pytest.mark.parametrize("user",[ADMIN,VIEWER])
def test_full_access_roles(environment,user):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    result = loaded(environment,user=user)

    assert result.individual_rules==()
    assert result.department_rules==()
    assert allowed(environment,user=user) is True


@pytest.mark.parametrize(
    "user",[DISABLED,MISSING,None,"invalid"]
)
def test_invalid_identity_rejected(environment,user):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(PermissionLoadingError):
        loaded(environment,user=user)


@pytest.mark.parametrize("origin",list(Origin))
def test_corrupt_deny_revocation_blocks_loading(
    environment,origin
):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(
        environment,Origin.INDIVIDUAL,
        effect=Effect.ALLOW,
    )

    deny = grant(
        environment,origin,effect=Effect.DENY
    )

    _,revocations = table_names(origin)

    c.execute(
        f"INSERT INTO {revocations} VALUES (?,?,?,?)",
        (deny,ADMIN,"invalid","Corrupt fixture"),
    )

    with pytest.raises(PermissionLoadingError):
        loaded(environment)


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("target",["042","0","invalid"])
def test_malformed_deny_target_blocks_loading(
    environment,origin,target
):
    c,first,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.INDIVIDUAL)

    parent,_ = table_names(origin)

    subject = (
        "user_id"
        if origin is Origin.INDIVIDUAL
        else "department_id"
    )

    c.execute(f'''
        INSERT INTO {parent}
        ({subject},scope,target,effect,description,
         reason,granted_by,created_at,expires_at)
        VALUES (?,?,?,?,?,?,?,?,?)
    ''',(
        LIMITED if origin is Origin.INDIVIDUAL else first,
        "record",target,"DENY","","Corrupt fixture",
        ADMIN,NOW.isoformat(timespec="microseconds"),None,
    ))

    with pytest.raises(PermissionLoadingError):
        loaded(environment)


def test_missing_schema_rejected(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    c.execute("DROP TABLE individual_permission_revocations")

    with pytest.raises(PermissionLoadingError):
        loaded(environment)


def test_transaction_required(environment):
    with pytest.raises(PermissionLoadingError):
        loaded(environment)


def test_foreign_keys_required(environment):
    c,_,_ = environment
    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN")

    with pytest.raises(PermissionLoadingError):
        loaded(environment)


def test_read_only_transaction(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.INDIVIDUAL)
    c.commit()

    c.execute("PRAGMA query_only=ON")
    c.execute("BEGIN")

    assert allowed(environment) is True


def test_read_does_not_modify_database(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    grant(environment,Origin.INDIVIDUAL)

    changes = c.total_changes

    for _ in range(10):
        assert allowed(environment) is True

    assert c.total_changes==changes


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


def test_invalid_role_rejected(environment):
    c,_,_ = environment
    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "UPDATE users SET role='99' WHERE user_id=?",
        (LIMITED,),
    )

    with pytest.raises(PermissionLoadingError):
        loaded(environment)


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
