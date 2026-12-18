from dataclasses import asdict, FrozenInstanceError
from datetime import timedelta

import pytest

from test_batch_authorization_v9 import (
    candidate,
    grant,
    stamp,
    DEPARTMENT,
)

from backend.permissions.model import PermissionOrigin

from backend.permissions.navigation import (
    NavigationEntry,
    NavigationVisibility,
    build_navigation,
    navigation_visibility,
)

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)

from backend.permissions.permission_lifecycle import (
    table_names,
)

FULL = NavigationVisibility.FULL_ACCESS
NAV = NavigationVisibility.NAVIGATION_ONLY
HIDDEN = NavigationVisibility.HIDDEN

ORIGINS = tuple(PermissionOrigin)


def visible(data, user=None, now=None):
    c, admin, viewer, limited, current = data

    return {
        entry.code: entry.visibility
        for entry in build_navigation(
            c,
            limited if user is None else user,
            now=current if now is None else now,
        )
    }


def test_default_deny(candidate):
    assert visible(candidate) == {}


@pytest.mark.parametrize("origin", ORIGINS)
def test_single_document_ancestors(candidate, origin):
    c, admin, viewer, limited, now = candidate

    grant(candidate, origin, "record", "8", "ALLOW")

    assert visible(candidate) == {
        "ROOT": NAV,
        "ROOT-01": NAV,
        "ROOT-01-01": NAV,
    }

    assert authorize_records_v9(
        c, limited, (1, 3, 7, 8, 4, 6, 10), now=now
    ) == (
        False, False, False, True,
        False, False, False,
    )


@pytest.mark.parametrize("origin", ORIGINS)
def test_branch_inheritance(candidate, origin):
    grant(
        candidate, origin,
        "branch", "ROOT-01", "ALLOW",
    )

    assert visible(candidate) == {
        "ROOT": NAV,
        "ROOT-01": FULL,
        "ROOT-01-01": FULL,
    }


@pytest.mark.parametrize("origin", ORIGINS)
def test_sibling_prefix_isolation(candidate, origin):
    grant(
        candidate, origin,
        "branch", "ROOT-010", "ALLOW",
    )

    assert visible(candidate) == {
        "ROOT": NAV,
        "ROOT-010": FULL,
    }


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
def test_deny_subtree(
    candidate, allow_origin, deny_origin
):
    grant(
        candidate, allow_origin,
        "branch", "ROOT", "ALLOW",
    )

    grant(
        candidate, deny_origin,
        "branch", "ROOT-01", "DENY",
    )

    assert visible(candidate) == {
        "ROOT": FULL,
        "ROOT-010": FULL,
        "ROOT-02": FULL,
    }


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
def test_denied_topic_navigation_only(
    candidate, allow_origin, deny_origin
):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate, allow_origin,
        "record", "8", "ALLOW",
    )

    grant(
        candidate, deny_origin,
        "record", "7", "DENY",
    )

    assert visible(candidate) == {
        "ROOT": NAV,
        "ROOT-01": NAV,
        "ROOT-01-01": NAV,
    }

    assert authorize_records_v9(
        c, limited, (7, 8), now=now
    ) == (False, True)


@pytest.mark.parametrize("origin", ORIGINS)
def test_category_navigation(candidate, origin):
    grant(
        candidate, origin,
        "category", "image", "ALLOW",
    )

    assert visible(candidate) == {
        "ROOT": NAV,
        "ROOT-01": NAV,
        "ROOT-01-01": NAV,
    }


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "lifecycle", ("EXPIRED", "PENDING")
)
def test_inactive_permission(
    candidate, origin, lifecycle
):
    grant(
        candidate, origin,
        "branch", "ROOT", "ALLOW",
        lifecycle,
    )

    assert visible(candidate) == {}


@pytest.mark.parametrize("origin", ORIGINS)
def test_revocation(candidate, origin):
    c, admin, viewer, limited, now = candidate

    permission_id = grant(
        candidate, origin,
        "branch", "ROOT-01", "ALLOW",
    )

    assert visible(candidate)

    _, revocations = table_names(origin)

    c.execute(
        f"""
        INSERT INTO main.{revocations}
        (permission_id,revoked_by,revoked_at,reason)
        VALUES (?,?,?,?)
        """,
        (
            permission_id,
            admin,
            stamp(now),
            "Navigation revocation test",
        ),
    )

    assert visible(candidate) == {}


def test_department_deactivation(candidate):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.DEPARTMENT,
        "branch", "ROOT", "ALLOW",
    )

    assert visible(candidate)

    c.execute(
        """
        UPDATE main.departments
        SET is_active=0
        WHERE department_id=?
        """,
        (DEPARTMENT,),
    )

    assert visible(candidate) == {}


def test_individual_survives_department_change(
    candidate
):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.DEPARTMENT,
        "branch", "ROOT-02", "ALLOW",
    )

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record", "8", "ALLOW",
    )

    assert "ROOT-02" in visible(candidate)

    c.execute(
        """
        UPDATE main.users
        SET department_id=NULL
        WHERE user_id=?
        """,
        (limited,),
    )

    assert visible(candidate) == {
        "ROOT": NAV,
        "ROOT-01": NAV,
        "ROOT-01-01": NAV,
    }


@pytest.mark.parametrize("role_index", (1, 2))
def test_privileged_roles(candidate, role_index):
    result = visible(
        candidate,
        user=candidate[role_index],
    )

    assert result == {
        "ROOT": FULL,
        "ROOT-01": FULL,
        "ROOT-01-01": FULL,
        "ROOT-010": FULL,
        "ROOT-02": FULL,
    }


def test_metadata_minimization(candidate):
    c, admin, viewer, limited, now = candidate

    c.execute(
        """
        UPDATE main.records
        SET title='SECRET_TITLE',
            platform='SECRET_PLATFORM',
            part='SECRET_PART'
        WHERE id=7
        """
    )

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record", "8", "ALLOW",
    )

    entries = build_navigation(
        c, limited, now=now
    )

    assert len(entries) == 3

    for entry in entries:
        assert set(asdict(entry)) == {
            "record_id",
            "code",
            "visibility",
        }

        assert "SECRET" not in repr(entry)

        for attribute in (
            "title", "platform", "part",
            "filename", "stored", "restricted",
            "reason", "description",
        ):
            assert not hasattr(entry, attribute)

        with pytest.raises(FrozenInstanceError):
            entry.code = "OTHER"


def test_hidden_identity(candidate):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record", "8", "ALLOW",
    )

    for identity in (2, 4, 5, 6, 8, 9, 10, 999):
        assert navigation_visibility(
            c, limited, identity, now=now
        ) is HIDDEN

    assert navigation_visibility(
        c, limited, 7, now=now
    ) is NAV


@pytest.mark.parametrize(
    "identity",
    (None, True, False, 0, -1, "7", 7.0, 2**63),
)
def test_invalid_identity(candidate, identity):
    c, admin, viewer, limited, now = candidate

    assert navigation_visibility(
        c, limited, identity, now=now
    ) is HIDDEN


@pytest.mark.parametrize(
    "user",
    (
        None,
        "",
        "unknown",
        1,
        "00000000-0000-4000-8000-000000000099",
    ),
)
def test_invalid_user(candidate, user):
    c, admin, viewer, limited, now = candidate

    assert build_navigation(
        c, user, now=now
    ) == ()


def test_disabled_user(candidate):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "branch", "ROOT", "ALLOW",
    )

    c.execute(
        """
        UPDATE main.users
        SET digest='!disabled'
        WHERE user_id=?
        """,
        (limited,),
    )

    assert visible(candidate) == {}


def test_temp_schema_rejected(candidate):
    c, admin, viewer, limited, now = candidate

    c.execute(
        "CREATE TEMP TABLE records(id INTEGER)"
    )

    assert build_navigation(
        c, admin, now=now
    ) == ()


def test_attached_database_rejected(candidate):
    c, admin, viewer, limited, now = candidate

    c.execute(
        "ATTACH DATABASE ':memory:' AS external_db"
    )

    assert build_navigation(
        c, admin, now=now
    ) == ()


def test_check_bypass_rejected(candidate):
    c, admin, viewer, limited, now = candidate

    c.execute(
        "PRAGMA ignore_check_constraints=ON"
    )

    try:
        assert build_navigation(
            c, admin, now=now
        ) == ()
    finally:
        c.execute(
            "PRAGMA ignore_check_constraints=OFF"
        )


def test_transaction_required(candidate):
    c, admin, viewer, limited, now = candidate

    c.commit()

    assert build_navigation(
        c, admin, now=now
    ) == ()


def test_rollback_revalidation(candidate):
    c, admin, viewer, limited, now = candidate

    assert visible(candidate) == {}

    c.execute("SAVEPOINT navigation_test")

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "branch", "ROOT", "ALLOW",
    )

    assert visible(candidate)

    c.execute("ROLLBACK TO navigation_test")
    c.execute("RELEASE navigation_test")

    assert visible(candidate) == {}


def test_deterministic_order(candidate):
    c, admin, viewer, limited, now = candidate

    first = build_navigation(
        c, admin, now=now
    )

    second = build_navigation(
        c, admin, now=now
    )

    assert first == second

    assert tuple(
        entry.code for entry in first
    ) == tuple(
        sorted(entry.code for entry in first)
    )


def test_hidden_entry_rejected():
    with pytest.raises(ValueError):
        NavigationEntry(1, "ROOT", HIDDEN)


@pytest.mark.parametrize(
    "code",
    ("", "root", "ROOT--01", "ROOT/01",
     "A-B-C-D-E-F-G-H-I-J-K"),
)
def test_invalid_navigation_code(code):
    with pytest.raises(ValueError):
        NavigationEntry(1, code, NAV)


def test_ten_level_navigation(candidate):
    c, admin, viewer, limited, now = candidate

    code = "ROOT-01-01"

    for depth in range(4, 11):
        code += "-01"

        c.execute(
            """
            INSERT INTO main.records
            (id,code,title,kind,platform,part,
             restricted,filename,stored)
            VALUES (?,?,?,'topic','','',0,NULL,NULL)
            """,
            (100 + depth, code, "Deep topic"),
        )

    c.execute(
        """
        INSERT INTO main.records
        (id,code,title,kind,platform,part,
         restricted,filename,stored)
        VALUES (200,?,?,'document','','',0,NULL,NULL)
        """,
        (code, "Deep document"),
    )

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record", "200", "ALLOW",
    )

    entries = build_navigation(
        c, limited, now=now
    )

    assert len(entries) == 10

    assert all(
        entry.visibility is NAV
        for entry in entries
    )

    assert max(
        len(entry.code.split("-"))
        for entry in entries
    ) == 10

    assert authorize_records_v9(
        c,
        limited,
        tuple(
            entry.record_id for entry in entries
        ) + (200,),
        now=now,
    ) == (False,) * 10 + (True,)
