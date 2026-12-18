import pytest

from backend.permissions.model import (
    PermissionRule,
    PermissionOrigin as Origin,
    PermissionScope as Scope,
    PermissionEffect as Effect,
)
from backend.permissions.identity_renewal import (
    grant_permission_by_identity,
)
from backend.permissions.database_authorization_v3 import (
    authorize_record_v3,
)
from backend.permissions.permission_lifecycle import (
    revoke_permission,
    load_permission_metadata,
    table_names,
)
from backend.permissions.permission_metadata import (
    permission_status,
    PermissionStatus,
)
from backend.permissions.branch_binding import (
    load_branch_binding,
)
from backend.permissions.record_identity import (
    record_identity_state,
)
from backend.permissions.department_association import (
    assign_user_department,
    remove_user_department,
)
from backend.permissions.department_repository import (
    change_department_status,
)

from test_permission_identity_loader_v2 import (
    env,
    grant,
    ADMIN,
    LIMITED,
    VIEWER,
    NOW,
    LATER,
    AFTER,
)


pytestmark = pytest.mark.security


def allowed(env,record_id,now=NOW,user=LIMITED):
    result = authorize_record_v3(
        env[0],user,record_id,now=now
    )

    assert type(result) is bool
    return result


def renew(
    env,
    origin,
    *,
    effect=Effect.ALLOW,
    now=LATER,
    expires_at=None,
):
    c,first,second = env

    subject = (
        LIMITED
        if origin is Origin.INDIVIDUAL
        else first
    )

    result = grant_permission_by_identity(
        c,
        ADMIN,
        subject,
        PermissionRule(
            Scope.BRANCH,
            "ROOT-01",
            effect,
            origin,
        ),
        reason="Lifecycle regression approval",
        now=now,
        expires_at=expires_at,
    )

    return (
        result.permission_id
        if origin is Origin.INDIVIDUAL
        else result
    )


def recreate(env):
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


def verify_integrity(c):
    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_complete_branch_identity_lifecycle(
    env,origin,effect
):
    c = env[0]

    if effect is Effect.DENY:
        grant(
            env,Origin.INDIVIDUAL,
            scope=Scope.CATEGORY,
            target="topic",
        )

    old_permission = grant(
        env,origin,effect=effect
    )

    old_binding = load_branch_binding(
        c,origin,old_permission
    )

    assert old_binding.record_id == 2

    assert allowed(env,2) is (
        effect is Effect.ALLOW
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    new_id = recreate(env)

    assert record_identity_state(
        c,2
    ) == "RETIRED"

    assert record_identity_state(
        c,new_id
    ) == "ACTIVE"

    assert allowed(env,2) is False

    assert allowed(env,new_id) is (
        effect is Effect.DENY
    )

    new_permission = renew(
        env,origin,effect=effect
    )

    assert new_permission != old_permission

    assert load_branch_binding(
        c,origin,old_permission
    ).record_id == 2

    assert load_branch_binding(
        c,origin,new_permission
    ).record_id == new_id

    assert allowed(
        env,new_id,LATER
    ) is (effect is Effect.ALLOW)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    revoke_permission(
        c,ADMIN,origin,new_permission,
        reason="Lifecycle test revocation",
        now=AFTER,
    )

    assert allowed(
        env,new_id,AFTER
    ) is (effect is Effect.DENY)

    assert permission_status(
        load_permission_metadata(
            c,origin,new_permission
        ),
        now=AFTER,
    ) is PermissionStatus.REVOKED

    assert permission_status(
        load_permission_metadata(
            c,origin,old_permission
        ),
        now=AFTER,
    ) is PermissionStatus.ACTIVE

    # Historical metadata remains intact.
    # Retired identity prevents effective access.

    verify_integrity(c)


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_expiration_and_renewal_history(
    env,origin,effect
):
    c = env[0]

    if effect is Effect.DENY:
        grant(
            env,Origin.INDIVIDUAL,
            scope=Scope.CATEGORY,
            target="topic",
        )

    first = grant(
        env,origin,
        effect=effect,
        expires_at=LATER,
    )

    assert allowed(env,2) is (
        effect is Effect.ALLOW
    )

    assert allowed(env,2,LATER) is (
        effect is Effect.DENY
    )

    second = renew(
        env,origin,
        effect=effect,
        now=LATER,
        expires_at=AFTER,
    )

    assert second != first

    assert allowed(env,2,LATER) is (
        effect is Effect.ALLOW
    )

    assert allowed(env,2,AFTER) is (
        effect is Effect.DENY
    )

    for permission_id in (first,second):
        metadata = load_permission_metadata(
            c,origin,permission_id
        )

        assert permission_status(
            metadata,now=AFTER
        ) is PermissionStatus.EXPIRED

        assert load_branch_binding(
            c,origin,permission_id
        ).record_id == 2

    verify_integrity(c)


@pytest.mark.parametrize("origin",list(Origin))
@pytest.mark.parametrize("effect",list(Effect))
def test_revocation_and_renewal_history(
    env,origin,effect
):
    c = env[0]

    if effect is Effect.DENY:
        grant(
            env,Origin.INDIVIDUAL,
            scope=Scope.CATEGORY,
            target="topic",
        )

    first = grant(
        env,origin,effect=effect
    )

    revoke_permission(
        c,ADMIN,origin,first,
        reason="First grant revoked",
        now=LATER,
    )

    assert allowed(env,2,LATER) is (
        effect is Effect.DENY
    )

    second = renew(
        env,origin,
        effect=effect,
        now=LATER,
    )

    assert second != first

    assert allowed(env,2,LATER) is (
        effect is Effect.ALLOW
    )

    assert permission_status(
        load_permission_metadata(
            c,origin,first
        ),
        now=LATER,
    ) is PermissionStatus.REVOKED

    assert permission_status(
        load_permission_metadata(
            c,origin,second
        ),
        now=LATER,
    ) is PermissionStatus.ACTIVE

    verify_integrity(c)


@pytest.mark.parametrize("origin",list(Origin))
def test_recreation_and_renewal_rollback(
    env,origin
):
    c = env[0]

    old_permission = grant(env,origin)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    new_id = recreate(env)

    new_permission = renew(env,origin)

    assert allowed(
        env,new_id,LATER
    ) is True

    c.rollback()
    c.execute("BEGIN IMMEDIATE")

    assert record_identity_state(
        c,2
    ) == "ACTIVE"

    assert record_identity_state(
        c,new_id
    ) == "UNKNOWN"

    assert allowed(env,2,LATER) is True

    assert allowed(
        env,new_id,LATER
    ) is False

    parent,_ = table_names(origin)

    assert c.execute(
        f"SELECT id FROM {parent} WHERE id=?",
        (new_permission,),
    ).fetchone() is None

    assert load_branch_binding(
        c,origin,old_permission
    ).record_id == 2

    verify_integrity(c)


@pytest.mark.parametrize("origin",list(Origin))
def test_revocation_rollback_restores_access(
    env,origin
):
    c = env[0]

    permission_id = grant(env,origin)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    revoke_permission(
        c,ADMIN,origin,permission_id,
        reason="Temporary transaction revocation",
        now=LATER,
    )

    assert allowed(env,2,LATER) is False

    c.rollback()
    c.execute("BEGIN IMMEDIATE")

    assert allowed(env,2,LATER) is True

    assert permission_status(
        load_permission_metadata(
            c,origin,permission_id
        ),
        now=LATER,
    ) is PermissionStatus.ACTIVE

    verify_integrity(c)


@pytest.mark.parametrize("origin",list(Origin))
def test_repeated_branch_recreation(
    env,origin
):
    c = env[0]

    old_permission = grant(env,origin)

    current_id = 2
    retired = []

    for step in range(5):
        retired.append(current_id)

        c.execute(
            "DELETE FROM records WHERE id=?",
            (current_id,),
        )

        current_id = c.execute(
            "INSERT INTO records(code,kind) "
            "VALUES ('ROOT-01','topic')"
        ).lastrowid

        assert current_id not in retired

        assert allowed(
            env,current_id,LATER
        ) is False

        for old_id in retired:
            assert record_identity_state(
                c,old_id
            ) == "RETIRED"

            assert allowed(
                env,old_id,LATER
            ) is False

    assert load_branch_binding(
        c,origin,old_permission
    ).record_id == 2

    renew(env,origin)

    assert allowed(
        env,current_id,LATER
    ) is True

    verify_integrity(c)


@pytest.mark.parametrize("origin",list(Origin))
def test_record_identity_reuse_blocked(
    env,origin
):
    c = env[0]

    grant(
        env,origin,
        scope=Scope.RECORD,
        target="3",
    )

    assert allowed(env,3) is True

    c.execute(
        "DELETE FROM records WHERE id=3"
    )

    for command in (
        "INSERT",
        "INSERT OR REPLACE",
        "INSERT OR IGNORE",
    ):
        with pytest.raises(Exception):
            c.execute(
                command
                + " INTO records(id,code,kind) "
                "VALUES (3,'ROOT','document')"
            )

    assert record_identity_state(
        c,3
    ) == "RETIRED"

    assert allowed(env,3) is False

    new_id = c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT','document')"
    ).lastrowid

    assert new_id != 3
    assert allowed(env,new_id) is False

    verify_integrity(c)


def test_department_transfer_rollback(env):
    c,first,second = env

    grant(env,Origin.DEPARTMENT)

    grant(
        env,Origin.DEPARTMENT,
        subject=second,
        effect=Effect.DENY,
    )

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    assert allowed(env,2) is True

    assign_user_department(
        c,ADMIN,LIMITED,second
    )

    assert allowed(env,2) is False

    c.rollback()
    c.execute("BEGIN IMMEDIATE")

    assert allowed(env,2) is True

    verify_integrity(c)


def test_department_deactivation_rollback(env):
    c,first,second = env

    grant(env,Origin.DEPARTMENT)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    change_department_status(
        c,ADMIN,first,False,now=LATER
    )

    assert allowed(env,2,LATER) is False

    c.rollback()
    c.execute("BEGIN IMMEDIATE")

    assert allowed(env,2,LATER) is True

    verify_integrity(c)


def test_department_removal_rollback(env):
    c = env[0]

    grant(env,Origin.DEPARTMENT)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    remove_user_department(
        c,ADMIN,LIMITED
    )

    assert allowed(env,2) is False

    c.rollback()
    c.execute("BEGIN IMMEDIATE")

    assert allowed(env,2) is True

    verify_integrity(c)


def test_user_deactivation_rollback(env):
    c = env[0]

    grant(env,Origin.INDIVIDUAL)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "UPDATE users SET digest='!disabled' "
        "WHERE user_id=?",
        (LIMITED,),
    )

    assert allowed(env,2) is False

    c.rollback()
    c.execute("BEGIN IMMEDIATE")

    assert allowed(env,2) is True

    verify_integrity(c)


def test_role_change_and_rollback(env):
    c = env[0]

    assert allowed(env,2) is False

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "UPDATE users SET role='02' "
        "WHERE user_id=?",
        (LIMITED,),
    )

    assert allowed(env,2) is True

    c.rollback()
    c.execute("BEGIN IMMEDIATE")

    assert allowed(env,2) is False

    verify_integrity(c)


def test_cross_origin_deny_after_recreation(env):
    c = env[0]

    grant(
        env,Origin.INDIVIDUAL,
        scope=Scope.CATEGORY,
        target="topic",
    )

    old_permission = grant(
        env,Origin.DEPARTMENT,
        effect=Effect.DENY,
    )

    assert allowed(env,2) is False

    new_id = recreate(env)

    assert allowed(env,new_id) is True

    new_permission = renew(
        env,Origin.DEPARTMENT,
        effect=Effect.DENY,
    )

    assert allowed(
        env,new_id,LATER
    ) is False

    revoke_permission(
        c,ADMIN,
        Origin.DEPARTMENT,
        new_permission,
        reason="New branch restriction removed",
        now=AFTER,
    )

    assert allowed(
        env,new_id,AFTER
    ) is True

    assert load_branch_binding(
        c,Origin.DEPARTMENT,old_permission
    ).record_id == 2

    verify_integrity(c)


@pytest.mark.parametrize("user",[ADMIN,VIEWER])
def test_full_access_roles_after_recreation(
    env,user
):
    new_id = recreate(env)

    assert allowed(
        env,2,user=user
    ) is False

    assert allowed(
        env,new_id,user=user
    ) is True

    verify_integrity(env[0])
