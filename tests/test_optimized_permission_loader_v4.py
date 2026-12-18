from datetime import datetime, timezone, timedelta
from types import SimpleNamespace

import pytest

from test_migration_v5_schema import v4

from backend.database.atomic_migration_v5 import (
    prepare_atomic_v5_candidate,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

from backend.permissions.identity_rule_loader import (
    load_effective_permission_rules_v3,
)

from backend.permissions.identity_rule_loader_v4 import (
    load_effective_permission_rules_v4,
)

from backend.permissions.database_authorization_v3 import (
    authorize_record_v3,
)

from backend.permissions.database_authorization_v4 import (
    authorize_record_v4,
)

from backend.permissions.identity_renewal import (
    grant_permission_by_identity,
)

from backend.permissions.permission_lifecycle import (
    revoke_permission,
)

from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)

from backend.permissions.rule_loader import (
    PermissionLoadingError,
)

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)
CREATED = NOW - timedelta(days=2)
EXPIRED = NOW - timedelta(days=1)


@pytest.fixture(params=(0, 1))
def candidate(request):
    fixture = v4.__wrapped__(
        SimpleNamespace(param=request.param)
    )

    c = next(fixture)

    try:
        c.execute("DELETE FROM user_permissions")

        admin = c.execute(
            "SELECT user_id FROM users WHERE role='01'"
        ).fetchone()[0]

        limited = c.execute(
            "SELECT user_id FROM users WHERE role='03'"
        ).fetchone()[0]

        prepare_atomic_v5_candidate(
            c,
            expected_source_schema_sha256=schema_fingerprint(c),
            now=NOW,
        )

        yield c, admin, limited

    finally:
        fixture.close()


def compare(c, user, now=NOW):
    reference = load_effective_permission_rules_v3(
        c, user, now=now
    )

    optimized = load_effective_permission_rules_v4(
        c, user, now=now
    )

    assert optimized == reference

    for record_id in (1, 2, 999999):
        assert authorize_record_v4(
            c, user, record_id, now=now
        ) is authorize_record_v3(
            c, user, record_id, now=now
        )


def grant(c, admin, user, scope, target, effect,
          expires_at=None):

    return grant_permission_by_identity(
        c,
        admin,
        user,
        PermissionRule(
            scope,
            target,
            effect,
            PermissionOrigin.INDIVIDUAL,
        ),
        reason="Integration test",
        description="Synthetic metadata",
        expires_at=expires_at,
        now=CREATED,
    )


@pytest.mark.parametrize(
    "scope,target",
    (
        (PermissionScope.CATEGORY, "document"),
        (PermissionScope.BRANCH, "ROOT"),
        (PermissionScope.RECORD, "2"),
    ),
)
@pytest.mark.parametrize(
    "effect",
    (PermissionEffect.ALLOW, PermissionEffect.DENY),
)
@pytest.mark.parametrize(
    "expired",
    (False, True),
)
def test_rule_equivalence(
    candidate, scope, target, effect, expired
):
    c, admin, user = candidate

    grant(
        c, admin, user, scope, target, effect,
        EXPIRED if expired else None
    )

    compare(c, user)
    compare(c, admin)


def test_default_deny(candidate):
    c, admin, user = candidate

    compare(c, user)

    assert authorize_record_v4(
        c, user, 2, now=NOW
    ) is False


def test_deny_priority(candidate):
    c, admin, user = candidate

    grant(
        c, admin, user,
        PermissionScope.BRANCH,
        "ROOT",
        PermissionEffect.ALLOW,
    )

    grant(
        c, admin, user,
        PermissionScope.RECORD,
        "2",
        PermissionEffect.DENY,
    )

    compare(c, user)

    assert authorize_record_v4(
        c, user, 2, now=NOW
    ) is False


def test_revocation_freshness(candidate):
    c, admin, user = candidate

    permission = grant(
        c, admin, user,
        PermissionScope.RECORD,
        "2",
        PermissionEffect.ALLOW,
    )

    assert authorize_record_v4(
        c, user, 2, now=NOW
    ) is True

    c.execute("SAVEPOINT revocation_test")

    revoke_permission(
        c,
        admin,
        PermissionOrigin.INDIVIDUAL,
        permission.permission_id,
        reason="Revocation integration test",
        now=NOW,
    )

    compare(c, user)

    assert authorize_record_v4(
        c, user, 2, now=NOW
    ) is False

    c.execute("ROLLBACK TO revocation_test")
    c.execute("RELEASE revocation_test")

    compare(c, user)

    assert authorize_record_v4(
        c, user, 2, now=NOW
    ) is True


def test_expiration_boundary(candidate):
    c, admin, user = candidate

    grant(
        c, admin, user,
        PermissionScope.RECORD,
        "2",
        PermissionEffect.ALLOW,
        NOW,
    )

    earlier = NOW - timedelta(microseconds=1)

    compare(c, user, earlier)
    compare(c, user, NOW)

    assert authorize_record_v4(
        c, user, 2, now=earlier
    ) is True

    assert authorize_record_v4(
        c, user, 2, now=NOW
    ) is False


def test_record_retirement(candidate):
    c, admin, user = candidate

    grant(
        c, admin, user,
        PermissionScope.RECORD,
        "2",
        PermissionEffect.ALLOW,
    )

    compare(c, user)

    c.execute("DELETE FROM records WHERE id=2")

    compare(c, user)

    assert authorize_record_v4(
        c, user, 2, now=NOW
    ) is False


def test_disabled_user(candidate):
    c, admin, user = candidate

    c.execute(
        "UPDATE users SET digest='!disabled' "
        "WHERE user_id=?",
        (user,),
    )

    assert authorize_record_v4(
        c, user, 2, now=NOW
    ) is False

    with pytest.raises(PermissionLoadingError):
        load_effective_permission_rules_v4(
            c, user, now=NOW
        )


def test_temporary_schema_rejected(candidate):
    c, admin, user = candidate

    c.execute("CREATE TEMP TABLE records(id INTEGER)")

    assert authorize_record_v4(
        c, admin, 2, now=NOW
    ) is False

    with pytest.raises(PermissionLoadingError):
        load_effective_permission_rules_v4(
            c, admin, now=NOW
        )


def test_attached_database_rejected(candidate):
    c, admin, user = candidate

    c.execute(
        "ATTACH DATABASE ':memory:' AS external_db"
    )

    assert authorize_record_v4(
        c, admin, 2, now=NOW
    ) is False


def test_missing_protection_trigger(candidate):
    c, admin, user = candidate

    c.execute(
        "DROP TRIGGER records_identity_update_guard"
    )

    assert authorize_record_v4(
        c, admin, 2, now=NOW
    ) is False


def test_invalid_record_id(candidate):
    c, admin, user = candidate

    for record_id in (
        None, True, False, 0, -1,
        "2", 2.0, 9223372036854775808,
    ):
        assert authorize_record_v4(
            c, admin, record_id, now=NOW
        ) is False


def test_corrupt_inactive_metadata(candidate):
    c, admin, user = candidate

    grant(
        c, admin, user,
        PermissionScope.CATEGORY,
        "document",
        PermissionEffect.ALLOW,
    )

    permission = grant(
        c, admin, user,
        PermissionScope.RECORD,
        "2",
        PermissionEffect.DENY,
        EXPIRED,
    )

    assert authorize_record_v4(
        c, user, 2, now=NOW
    ) is True

    # Restore every original trigger after injecting corruption.
    # Rejection must not depend only on missing triggers.
    triggers = c.execute(
        "SELECT name,sql FROM main.sqlite_master "
        "WHERE type='trigger' "
        "AND tbl_name='individual_permissions_v2'"
    ).fetchall()

    assert triggers

    for name, sql in triggers:
        escaped = name.replace('"', '""')
        c.execute('DROP TRIGGER "' + escaped + '"')

    c.execute(
        "UPDATE individual_permissions_v2 "
        "SET description=? WHERE id=?",
        ("Corrupt\u200bmetadata", permission.permission_id),
    )

    for name, sql in triggers:
        c.execute(sql)

    with pytest.raises(PermissionLoadingError):
        load_effective_permission_rules_v4(
            c, user, now=NOW
        )

    assert authorize_record_v4(
        c, user, 2, now=NOW
    ) is False

    assert authorize_record_v3(
        c, user, 2, now=NOW
    ) is False


def test_no_active_transaction(candidate):
    c, admin, user = candidate

    c.commit()

    assert authorize_record_v4(
        c, admin, 2, now=NOW
    ) is False
