from datetime import timedelta

import pytest

from backend.permissions.database_authorization_v3 import (
    authorize_record_v3,
)
from backend.permissions.model import (
    PermissionOrigin as Origin,
    PermissionScope as Scope,
    PermissionEffect as Effect,
)
from backend.permissions.permission_lifecycle import (
    revoke_permission,
    table_names,
)
from backend.permissions.branch_binding import (
    binding_table,
)
from backend.permissions.department_association import (
    assign_user_department,
    remove_user_department,
)
from backend.permissions.department_repository import (
    change_department_status,
)

# Reuse the verified isolated identity loader fixture.
from test_permission_identity_loader_v2 import (
    env,
    grant,
    ADMIN,
    LIMITED,
    VIEWER,
    OTHER,
    MISSING,
    NOW,
    LATER,
    AFTER,
)


pytestmark = pytest.mark.security


def allowed(env,record_id=2,*,user=LIMITED,now=NOW):
    result = authorize_record_v3(
        env[0],user,record_id,now=now
    )

    assert type(result) is bool
    return result


def recreate_branch(env):
    c = env[0]

    c.execute(
        "DELETE FROM records WHERE id=2"
    )

    new_id = c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01','topic')"
    ).lastrowid

    assert new_id != 2
    return new_id


def add_child(env):
    return env[0].execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-01-01','topic')"
    ).lastrowid


def corrupt_with_restored_trigger(
    connection,
    trigger,
    sql,
    parameters=(),
):
    ddl = connection.execute(
        "SELECT sql FROM sqlite_master "
        "WHERE type='trigger' AND name=?",
        (trigger,),
    ).fetchone()

    if ddl is not None:
        triggers = [(trigger,ddl[0])]
    else:
        suffix = "_no_update"

        if not trigger.endswith(suffix):
            raise AssertionError(
                "Expected trigger not found"
            )

        table = trigger[:-len(suffix)]

        if table not in {
            "individual_permissions_v2",
            "department_permissions",
        }:
            raise AssertionError(
                "Unexpected corruption fixture table"
            )

        triggers = connection.execute(
            "SELECT name,sql FROM sqlite_master "
            "WHERE type='trigger' AND tbl_name=?",
            (table,),
        ).fetchall()

        assert triggers

    for name,definition in triggers:
        connection.execute(
            f'DROP TRIGGER "{name}"'
        )

    try:
        connection.execute(sql,parameters)
    finally:
        for name,definition in triggers:
            connection.execute(definition)


@pytest.mark.parametrize("record_id",[1,2,3])
def test_default_deny(env,record_id):
    assert allowed(env,record_id) is False


@pytest.mark.parametrize("user",[ADMIN,VIEWER])
@pytest.mark.parametrize("record_id",[1,2,3])
def test_full_access_roles(env,user,record_id):
    assert allowed(
        env,record_id,user=user
    ) is True


@pytest.mark.parametrize("origin",list(Origin))
def test_branch_allow(env,origin):
    grant(env,origin)

    assert allowed(env,2) is True
    assert allowed(env,1) is False
    assert allowed(env,3) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_branch_descendant_access(env,origin):
    child_id = add_child(env)

    grant(env,origin)

    assert allowed(env,2) is True
    assert allowed(env,child_id) is True


@pytest.mark.parametrize("origin",list(Origin))
def test_record_allow_is_exact(env,origin):
    grant(env,origin,scope=Scope.RECORD)

    assert allowed(env,3) is True
    assert allowed(env,1) is False
    assert allowed(env,2) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_category_allow_is_exact(env,origin):
    grant(env,origin,scope=Scope.CATEGORY)

    assert allowed(env,3) is True
    assert allowed(env,1) is False
    assert allowed(env,2) is False


@pytest.mark.parametrize("allow_origin",list(Origin))
@pytest.mark.parametrize("deny_origin",list(Origin))
@pytest.mark.parametrize("allow_scope",list(Scope))
@pytest.mark.parametrize("deny_scope",list(Scope))
def test_deny_precedence(
    env,allow_origin,deny_origin,
    allow_scope,deny_scope,
):
    targets = {
        Scope.CATEGORY:"document",
        Scope.BRANCH:"ROOT",
        Scope.RECORD:"3",
    }

    grant(
        env,allow_origin,
        scope=allow_scope,
        target=targets[allow_scope],
    )

    assert allowed(env,3) is True

    grant(
        env,deny_origin,
        scope=deny_scope,
        target=targets[deny_scope],
        effect=Effect.DENY,
    )

    assert allowed(env,3) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_retired_branch_allow_not_inherited(
    env,origin
):
    grant(env,origin)

    assert allowed(env,2) is True

    new_id = recreate_branch(env)

    assert allowed(env,2) is False
    assert allowed(env,new_id) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_retired_branch_deny_not_inherited(
    env,origin
):
    grant(
        env,Origin.INDIVIDUAL,
        scope=Scope.CATEGORY,
        target="topic",
    )

    grant(env,origin,effect=Effect.DENY)

    assert allowed(env,2) is False

    new_id = recreate_branch(env)

    # The independent category grant still applies.
    # The retired branch DENY must not follow the code.
    assert allowed(env,new_id) is True


@pytest.mark.parametrize("origin",list(Origin))
def test_recreated_branch_explicit_new_allow(
    env,origin
):
    grant(env,origin)

    new_id = recreate_branch(env)

    assert allowed(env,new_id) is False

    grant(env,origin,now=LATER)

    assert allowed(
        env,new_id,now=LATER
    ) is True


@pytest.mark.parametrize("origin",list(Origin))
def test_recreated_branch_explicit_new_deny(
    env,origin
):
    grant(
        env,Origin.INDIVIDUAL,
        scope=Scope.CATEGORY,
        target="topic",
    )

    grant(env,origin,effect=Effect.DENY)

    new_id = recreate_branch(env)

    assert allowed(env,new_id) is True

    grant(
        env,origin,
        effect=Effect.DENY,
        now=LATER,
    )

    assert allowed(
        env,new_id,now=LATER
    ) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_deleted_record_allow_not_inherited(
    env,origin
):
    grant(env,origin,scope=Scope.RECORD)

    assert allowed(env,3) is True

    c = env[0]

    c.execute(
        "DELETE FROM records WHERE id=3"
    )

    new_id = c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT','document')"
    ).lastrowid

    assert new_id != 3
    assert allowed(env,3) is False
    assert allowed(env,new_id) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_deleted_record_deny_not_inherited(
    env,origin
):
    grant(
        env,Origin.INDIVIDUAL,
        scope=Scope.CATEGORY,
    )

    grant(
        env,origin,
        scope=Scope.RECORD,
        effect=Effect.DENY,
    )

    assert allowed(env,3) is False

    c = env[0]

    c.execute(
        "DELETE FROM records WHERE id=3"
    )

    new_id = c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT','document')"
    ).lastrowid

    assert allowed(env,new_id) is True


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("scope",list(Scope))
def test_expired_allow_denied(env,origin,scope):
    grant(
        env,origin,
        scope=scope,
        expires_at=LATER,
    )

    record_id = 2 if scope is Scope.BRANCH else 3

    assert allowed(env,record_id) is True

    assert allowed(
        env,record_id,
        now=LATER-timedelta(microseconds=1),
    ) is True

    assert allowed(
        env,record_id,now=LATER
    ) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_expired_deny_stops_blocking(env,origin):
    grant(
        env,Origin.INDIVIDUAL,
        scope=Scope.CATEGORY,
        target="topic",
    )

    grant(
        env,origin,
        effect=Effect.DENY,
        expires_at=LATER,
    )

    assert allowed(env) is False
    assert allowed(env,now=LATER) is True


@pytest.mark.parametrize("origin",list(Origin))
def test_revoked_allow_denied(env,origin):
    permission_id = grant(env,origin)

    assert allowed(env) is True

    revoke_permission(
        env[0],ADMIN,origin,permission_id,
        reason="Access withdrawn",
        now=LATER,
    )

    assert allowed(env,now=LATER) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_revoked_deny_stops_blocking(env,origin):
    grant(
        env,Origin.INDIVIDUAL,
        scope=Scope.CATEGORY,
        target="topic",
    )

    permission_id = grant(
        env,origin,effect=Effect.DENY
    )

    assert allowed(env) is False

    revoke_permission(
        env[0],ADMIN,origin,permission_id,
        reason="Restriction withdrawn",
        now=LATER,
    )

    assert allowed(env,now=LATER) is True


@pytest.mark.parametrize("origin",list(Origin))
def test_pending_allow_denied(env,origin):
    grant(env,origin,now=LATER)

    assert allowed(env) is False
    assert allowed(env,now=LATER) is True


def test_department_transfer(env):
    c,first,second = env

    grant(env,Origin.DEPARTMENT)

    assert allowed(env) is True

    assign_user_department(
        c,ADMIN,LIMITED,second
    )

    assert allowed(env) is False


def test_department_transfer_to_deny(env):
    c,first,second = env

    grant(env,Origin.INDIVIDUAL)

    grant(
        env,Origin.DEPARTMENT,
        subject=second,
        effect=Effect.DENY,
    )

    assert allowed(env) is True

    assign_user_department(
        c,ADMIN,LIMITED,second
    )

    assert allowed(env) is False


def test_department_removal(env):
    grant(env,Origin.DEPARTMENT)

    assert allowed(env) is True

    remove_user_department(
        env[0],ADMIN,LIMITED
    )

    assert allowed(env) is False


def test_individual_survives_department_removal(env):
    grant(env,Origin.INDIVIDUAL)
    grant(env,Origin.DEPARTMENT)

    remove_user_department(
        env[0],ADMIN,LIMITED
    )

    assert allowed(env) is True


def test_department_deactivation_reactivation(env):
    c,first,second = env

    grant(env,Origin.DEPARTMENT)

    assert allowed(env) is True

    change_department_status(
        c,ADMIN,first,False,now=LATER
    )

    assert allowed(env,now=LATER) is False

    change_department_status(
        c,ADMIN,first,True,now=AFTER
    )

    assert allowed(env,now=AFTER) is True


@pytest.mark.parametrize(
    "user",
    [OTHER,MISSING,None,"invalid",123],
)
def test_invalid_user_denied(env,user):
    assert allowed(env,user=user) is False


def test_disabled_user_denied(env):
    grant(env,Origin.INDIVIDUAL)

    assert allowed(env) is True

    env[0].execute(
        "UPDATE users SET digest='!disabled' "
        "WHERE user_id=?",
        (LIMITED,),
    )

    assert allowed(env) is False


def test_invalid_role_denied(env):
    env[0].execute(
        "UPDATE users SET role='99' "
        "WHERE user_id=?",
        (LIMITED,),
    )

    assert allowed(env) is False


@pytest.mark.parametrize(
    "record_id",
    [
        None,True,False,0,-1,"2",2.0,
        9223372036854775808,999999,
    ],
)
def test_invalid_record_id_denied(env,record_id):
    assert allowed(
        env,record_id,user=ADMIN
    ) is False


@pytest.mark.parametrize("user",[ADMIN,VIEWER,LIMITED])
def test_deleted_record_denied(env,user):
    env[0].execute(
        "DELETE FROM records WHERE id=2"
    )

    assert allowed(
        env,2,user=user
    ) is False


def test_legacy_permission_ignored(env):
    env[0].execute(
        "INSERT INTO user_permissions "
        "VALUES (?,'branch','ROOT')",
        (LIMITED,),
    )

    assert allowed(env) is False


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_missing_binding_denies_access(
    env,origin,effect
):
    grant(
        env,Origin.INDIVIDUAL,
        scope=Scope.CATEGORY,
        target="topic",
    )

    permission_id = grant(
        env,origin,effect=effect
    )

    table = binding_table(origin)

    corrupt_with_restored_trigger(
        env[0],
        table+"_no_delete",
        f"DELETE FROM {table} WHERE permission_id=?",
        (permission_id,),
    )

    assert allowed(env) is False


@pytest.mark.parametrize("origin",list(Origin))
def test_corrupt_expired_deny_fails_closed(
    env,origin
):
    grant(
        env,Origin.INDIVIDUAL,
        scope=Scope.CATEGORY,
        target="topic",
    )

    permission_id = grant(
        env,origin,
        effect=Effect.DENY,
        expires_at=LATER,
    )

    assert allowed(env,now=AFTER) is True

    parent,_ = table_names(origin)

    corrupt_with_restored_trigger(
        env[0],
        parent+"_no_update",
        f"UPDATE {parent} "
        "SET created_at='0000-invalid' "
        "WHERE id=?",
        (permission_id,),
    )

    assert allowed(env,now=AFTER) is False


@pytest.mark.parametrize("user",[ADMIN,VIEWER,LIMITED])
def test_missing_identity_protection_denies(
    env,user
):
    env[0].execute(
        "DROP TRIGGER records_attributes_immutable"
    )

    assert allowed(env,user=user) is False


@pytest.mark.parametrize("user",[ADMIN,VIEWER,LIMITED])
def test_transaction_required(env,user):
    env[0].commit()

    assert allowed(env,user=user) is False


@pytest.mark.parametrize("user",[ADMIN,VIEWER,LIMITED])
def test_foreign_keys_required(env,user):
    c = env[0]

    c.commit()
    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN")

    assert allowed(env,user=user) is False


def test_permission_rollback(env):
    grant(env,Origin.INDIVIDUAL)

    assert allowed(env) is True

    env[0].rollback()
    env[0].execute("BEGIN")

    assert allowed(env) is False


def test_record_hierarchy_corruption_denied(env):
    c = env[0]

    grant(
        env,Origin.INDIVIDUAL,
        scope=Scope.CATEGORY,
        target="topic",
    )

    assert allowed(env) is True

    corrupt_with_restored_trigger(
        c,
        "records_attributes_immutable",
        "UPDATE records SET code='MISSING-01' "
        "WHERE id=2",
    )

    assert allowed(env) is False
    assert allowed(env,user=ADMIN) is False


def test_database_integrity(env):
    c = env[0]

    grant(env,Origin.INDIVIDUAL)
    grant(env,Origin.DEPARTMENT)

    assert allowed(env) is True

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
