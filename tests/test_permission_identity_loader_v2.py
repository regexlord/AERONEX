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
    change_department_status,
)
from backend.permissions.department_association import (
    install_department_association_schema,
    assign_user_department,
    remove_user_department,
)
from backend.permissions.record_identity import (
    install_record_identity_protection,
)
from backend.permissions.branch_attributes import (
    install_branch_attribute_protection,
)
from backend.permissions.permission_renewal import (
    install_renewal_permission_schema,
)
from backend.permissions.branch_binding import (
    install_branch_binding_schema,
    binding_table,
)
from backend.permissions.individual_permission_repository import (
    grant_individual_permission,
)
from backend.permissions.department_permission_repository import (
    grant_department_permission,
)
from backend.permissions.permission_lifecycle import (
    revoke_permission,
    table_names,
)
from backend.permissions.rule_loader import (
    PermissionLoadingError,
)
from backend.permissions.identity_rule_loader import (
    load_effective_permission_rules_v3,
    load_identity_subject_rules,
)


pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
LIMITED = "22345678-1234-4234-8234-123456789abc"
VIEWER = "32345678-1234-4234-8234-123456789abc"
OTHER = "42345678-1234-4234-8234-123456789abc"
MISSING = "52345678-1234-4234-8234-123456789abc"

NOW = datetime(2026,1,1,tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=1)
AFTER = LATER + timedelta(hours=1)
BEFORE = NOW - timedelta(microseconds=1)


@pytest.fixture(params=[False,True])
def env(request):
    c = sqlite3.connect(":memory:")
    c.execute("PRAGMA foreign_keys=ON")
    c.execute(
        "PRAGMA recursive_triggers="
        + ("ON" if request.param else "OFF")
    )

    c.execute(
        "CREATE TABLE users("
        "user_id TEXT NOT NULL UNIQUE,"
        "role TEXT NOT NULL,"
        "digest TEXT NOT NULL)"
    )

    c.executemany(
        "INSERT INTO users VALUES (?,?,?)",
        [
            (ADMIN,"01","active"),
            (LIMITED,"03","active"),
            (VIEWER,"02","active"),
            (OTHER,"03","!disabled"),
        ],
    )

    c.execute(
        "CREATE TABLE records("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "code TEXT NOT NULL,"
        "kind TEXT NOT NULL)"
    )

    c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT','topic')"
    )

    c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    )

    c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT','document')"
    )

    c.execute(
        "CREATE TABLE user_permissions("
        "user_id TEXT,scope TEXT,target TEXT)"
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    install_department_schema(c)
    install_department_association_schema(c)
    install_record_identity_protection(c)
    install_branch_attribute_protection(c)
    install_renewal_permission_schema(c)
    install_branch_binding_schema(c)

    first = insert_department(
        c,ADMIN,"Engineering",now=NOW
    ).department_id

    second = insert_department(
        c,ADMIN,"Quality",now=NOW
    ).department_id

    assign_user_department(
        c,ADMIN,LIMITED,first
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    try:
        yield c,first,second
    finally:
        c.close()


def grant(
    env,
    origin,
    *,
    scope=Scope.BRANCH,
    effect=Effect.ALLOW,
    target=None,
    now=NOW,
    expires_at=None,
    subject=None,
):
    c,first,second = env

    if target is None:
        target = {
            Scope.BRANCH:"ROOT-01",
            Scope.RECORD:"3",
            Scope.CATEGORY:"document",
        }[scope]

    rule = PermissionRule(
        scope,target,effect,origin
    )

    if origin is Origin.INDIVIDUAL:
        result = grant_individual_permission(
            c,ADMIN,subject or LIMITED,rule,
            reason="Approved permission",
            now=now,
            expires_at=expires_at,
        )

        return result.permission_id

    return grant_department_permission(
        c,ADMIN,subject or first,rule,
        reason="Approved permission",
        now=now,
        expires_at=expires_at,
    )


def loaded(env,now=NOW,user=LIMITED):
    return load_effective_permission_rules_v3(
        env[0],user,now=now
    )


def rules(env,origin,now=NOW):
    result = loaded(env,now)

    return (
        result.individual_rules
        if origin is Origin.INDIVIDUAL
        else result.department_rules
    )


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("scope",list(Scope))
@pytest.mark.parametrize("effect",list(Effect))
def test_active_rule_loaded(env,origin,scope,effect):
    grant(env,origin,scope=scope,effect=effect)

    result = rules(env,origin)

    assert len(result) == 1
    assert result[0].scope is scope
    assert result[0].effect is effect
    assert result[0].origin is origin


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_retired_branch_not_loaded(env,origin,effect):
    grant(env,origin,effect=effect)

    env[0].execute(
        "DELETE FROM records WHERE id=2"
    )

    assert rules(env,origin) == ()


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_recreated_branch_no_inheritance(
    env,origin,effect
):
    grant(env,origin,effect=effect)

    c = env[0]

    c.execute("DELETE FROM records WHERE id=2")

    new_id = c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    ).lastrowid

    assert new_id != 2
    assert rules(env,origin) == ()


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_recreated_branch_new_grant(
    env,origin,effect
):
    grant(env,origin,effect=effect)

    c = env[0]

    c.execute("DELETE FROM records WHERE id=2")

    c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    )

    grant(env,origin,effect=effect,now=LATER)

    result = rules(env,origin,LATER)

    assert len(result) == 1
    assert result[0].effect is effect


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_retired_record_not_loaded(env,origin,effect):
    grant(
        env,origin,
        scope=Scope.RECORD,
        effect=effect,
    )

    env[0].execute(
        "DELETE FROM records WHERE id=3"
    )

    assert rules(env,origin) == ()


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("scope",list(Scope))
@pytest.mark.parametrize("effect",list(Effect))
def test_expiration_boundary(
    env,origin,scope,effect
):
    grant(
        env,origin,
        scope=scope,
        effect=effect,
        expires_at=LATER,
    )

    assert len(rules(env,origin,NOW)) == 1

    assert len(rules(
        env,origin,
        LATER-timedelta(microseconds=1),
    )) == 1

    assert rules(env,origin,LATER) == ()
    assert rules(env,origin,AFTER) == ()


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_pending_rule_not_loaded(env,origin,effect):
    grant(env,origin,effect=effect,now=LATER)

    assert rules(env,origin,NOW) == ()
    assert len(rules(env,origin,LATER)) == 1


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("scope",list(Scope))
@pytest.mark.parametrize("effect",list(Effect))
def test_revocation_boundary(
    env,origin,scope,effect
):
    permission_id = grant(
        env,origin,scope=scope,effect=effect
    )

    revoke_permission(
        env[0],ADMIN,origin,permission_id,
        reason="Permission withdrawn",
        now=LATER,
    )

    assert len(rules(env,origin,NOW)) == 1
    assert rules(env,origin,LATER) == ()
    assert rules(env,origin,AFTER) == ()


@pytest.mark.parametrize("origin",list(Origin))
def test_allow_and_deny_both_loaded(env,origin):
    grant(env,origin,effect=Effect.ALLOW)
    grant(env,origin,effect=Effect.DENY)

    result = rules(env,origin)

    assert len(result) == 2

    assert {rule.effect for rule in result} == {
        Effect.ALLOW,Effect.DENY
    }


def test_individual_and_department_loaded(env):
    grant(env,Origin.INDIVIDUAL)
    grant(env,Origin.DEPARTMENT,effect=Effect.DENY)

    result = loaded(env)

    assert len(result.individual_rules) == 1
    assert len(result.department_rules) == 1


def test_department_transfer(env):
    c,first,second = env

    grant(env,Origin.INDIVIDUAL)
    grant(env,Origin.DEPARTMENT)

    grant(
        env,Origin.DEPARTMENT,
        subject=second,
        effect=Effect.DENY,
    )

    assign_user_department(
        c,ADMIN,LIMITED,second
    )

    result = loaded(env)

    assert result.department_id == second
    assert len(result.individual_rules) == 1
    assert len(result.department_rules) == 1
    assert result.department_rules[0].effect is Effect.DENY


def test_department_removal(env):
    grant(env,Origin.INDIVIDUAL)
    grant(env,Origin.DEPARTMENT)

    remove_user_department(
        env[0],ADMIN,LIMITED
    )

    result = loaded(env)

    assert result.department_id is None
    assert len(result.individual_rules) == 1
    assert result.department_rules == ()


def test_department_deactivation(env):
    c,first,second = env

    grant(env,Origin.DEPARTMENT)

    change_department_status(
        c,ADMIN,first,False,now=LATER
    )

    result = loaded(env,LATER)

    assert result.department_id is None
    assert result.department_rules == ()


def test_department_reactivation(env):
    c,first,second = env

    grant(env,Origin.DEPARTMENT)

    change_department_status(
        c,ADMIN,first,False,now=LATER
    )

    change_department_status(
        c,ADMIN,first,True,now=AFTER
    )

    assert len(
        loaded(env,AFTER).department_rules
    ) == 1


@pytest.mark.parametrize("user",[ADMIN,VIEWER])
def test_full_access_roles(env,user):
    result = loaded(env,user=user)

    assert result.user_id == user
    assert result.department_id is None
    assert result.individual_rules == ()
    assert result.department_rules == ()


@pytest.mark.parametrize(
    "user",
    [OTHER,MISSING,"invalid",None,123],
)
def test_invalid_user_rejected(env,user):
    with pytest.raises(PermissionLoadingError):
        loaded(env,user=user)


def test_unknown_role_rejected(env):
    env[0].execute(
        "UPDATE users SET role='99' WHERE user_id=?",
        (LIMITED,),
    )

    with pytest.raises(PermissionLoadingError):
        loaded(env)


def test_legacy_permissions_ignored(env):
    env[0].execute(
        "INSERT INTO user_permissions "
        "VALUES (?,'branch','ROOT')",
        (LIMITED,),
    )

    assert loaded(env).individual_rules == ()


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
@pytest.mark.parametrize("expired",[False,True])
def test_missing_binding_fails_closed(
    env,origin,effect,expired
):
    c = env[0]

    permission_id = grant(
        env,origin,effect=effect,
        expires_at=LATER if expired else None,
    )

    binding = binding_table(origin)

    # Deliberate corruption in an isolated fixture.
    trigger = binding + "_no_delete"

    ddl = c.execute(
        "SELECT sql FROM sqlite_master "
        "WHERE type='trigger' AND name=?",
        (trigger,),
    ).fetchone()[0]

    c.execute(f"DROP TRIGGER {trigger}")

    c.execute(
        f"DELETE FROM {binding} "
        "WHERE permission_id=?",
        (permission_id,),
    )

    c.execute(ddl)

    with pytest.raises(PermissionLoadingError):
        loaded(env,AFTER)


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_mismatched_binding_fails_closed(
    env,origin,effect
):
    c = env[0]

    permission_id = grant(
        env,origin,effect=effect
    )

    binding = binding_table(origin)
    trigger = binding + "_no_update"

    ddl = c.execute(
        "SELECT sql FROM sqlite_master "
        "WHERE type='trigger' AND name=?",
        (trigger,),
    ).fetchone()[0]

    c.execute(f"DROP TRIGGER {trigger}")

    c.execute(
        f"UPDATE {binding} SET record_id=1 "
        "WHERE permission_id=?",
        (permission_id,),
    )

    c.execute(ddl)

    with pytest.raises(PermissionLoadingError):
        loaded(env)


@pytest.mark.parametrize("origin",list(Origin))
def test_corrupt_expired_deny_metadata(
    env,origin
):
    c = env[0]

    permission_id = grant(
        env,origin,
        effect=Effect.DENY,
        expires_at=LATER,
    )

    parent,_ = table_names(origin)

    triggers = c.execute(
        "SELECT name,sql FROM sqlite_master "
        "WHERE type='trigger' AND tbl_name=?",
        (parent,),
    ).fetchall()

    for name,ddl in triggers:
        c.execute(f'DROP TRIGGER "{name}"')

    c.execute(
        f"UPDATE {parent} SET created_at='0000-invalid' "
        "WHERE id=?",
        (permission_id,),
    )

    for name,ddl in triggers:
        c.execute(ddl)

    with pytest.raises(PermissionLoadingError):
        loaded(env,AFTER)


@pytest.mark.parametrize(
    "trigger",
    [
        "records_attributes_immutable",
        "records_attributes_insert_guard",
        "records_branch_delete_guard",
        "records_identity_register",
        "record_identity_registry_no_delete",
    ],
)
def test_missing_protection_trigger(env,trigger):
    env[0].execute(
        f"DROP TRIGGER {trigger}"
    )

    with pytest.raises(PermissionLoadingError):
        loaded(env)


def test_transaction_required(env):
    env[0].commit()

    with pytest.raises(PermissionLoadingError):
        loaded(env)


def test_foreign_keys_required(env):
    c = env[0]

    c.commit()
    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN")

    with pytest.raises(PermissionLoadingError):
        loaded(env)


def test_invalid_origin_rejected(env):
    with pytest.raises(PermissionLoadingError):
        load_identity_subject_rules(
            env[0],"individual",LIMITED,now=NOW
        )


def test_rollback_does_not_publish_permission(env):
    grant(env,Origin.INDIVIDUAL)

    assert len(
        loaded(env).individual_rules
    ) == 1

    env[0].rollback()
    env[0].execute("BEGIN")

    assert loaded(env).individual_rules == ()


def test_database_integrity(env):
    c = env[0]

    grant(env,Origin.INDIVIDUAL)
    grant(env,Origin.DEPARTMENT)

    loaded(env)

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
