"""Category and record permission security regression.

Expected decisions are independently calculated from
fixture records and explicitly supplied permission rules.

No production database or API integration.
"""

import pytest

from test_batch_authorization_v9 import (
    candidate,
    grant,
    stamp,
    DEPARTMENT,
)

from backend.permissions.model import PermissionOrigin

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)

from backend.permissions.navigation import (
    build_navigation,
    NavigationVisibility,
)

from backend.permissions.permission_lifecycle import (
    table_names,
)

ORIGINS = tuple(PermissionOrigin)

KINDS = (
    "topic",
    "document",
    "catalog",
    "image",
    "aircraft",
    "component",
)

EFFECTS = ("ALLOW", "DENY")


def fixture_records(data):
    connection = data[0]

    return tuple(
        tuple(row)
        for row in connection.execute(
            """
            SELECT id,code,kind
            FROM main.records
            ORDER BY id
            """
        ).fetchall()
    )


def ensure_categories(data):
    connection = data[0]

    existing = {
        row[2]
        for row in fixture_records(data)
    }

    for index, kind in enumerate(KINDS, start=100):
        if kind in existing:
            continue

        assert kind != "topic"

        connection.execute(
            """
            INSERT INTO main.records
            (id,code,title,kind,platform,part,
             restricted,filename,stored)
            VALUES (?,'ROOT',?,?,'','',0,NULL,NULL)
            """,
            (index, "Category fixture", kind),
        )

    assert {
        row[2]
        for row in fixture_records(data)
    } == set(KINDS)


def matches(row, scope, target):
    record_id, code, kind = row

    if scope == "category":
        return kind == target

    if scope == "record":
        return str(record_id) == target

    if scope == "branch":
        return (
            code == target
            or code.startswith(target + "-")
        )

    raise AssertionError("Unexpected test scope")


def expected_access(row, rules):
    effects = {
        effect
        for scope, target, effect in rules
        if matches(row, scope, target)
    }

    return (
        "ALLOW" in effects
        and "DENY" not in effects
    )


def compare_decisions(data, rules):
    c, admin, viewer, limited, now = data

    rows = fixture_records(data)

    ids = tuple(row[0] for row in rows)

    expected = tuple(
        expected_access(row, rules)
        for row in rows
    )

    actual = authorize_records_v9(
        c, limited, ids, now=now
    )

    assert actual == expected

    return rows, expected


def compare_navigation(data, rules):
    c, admin, viewer, limited, now = data

    rows, decisions = compare_decisions(
        data, rules
    )

    topics = {
        code: record_id
        for record_id, code, kind in rows
        if kind == "topic"
    }

    expected = {}
    full_topics = set()

    for row, allowed in zip(rows, decisions):
        if not allowed:
            continue

        record_id, code, kind = row

        if kind == "topic":
            full_topics.add(record_id)

        segments = code.split("-")

        for depth in range(
            1, len(segments) + 1
        ):
            prefix = "-".join(
                segments[:depth]
            )

            assert prefix in topics

            expected[prefix] = topics[prefix]

    expected_entries = tuple(
        (
            record_id,
            code,
            (
                NavigationVisibility.FULL_ACCESS
                if record_id in full_topics
                else NavigationVisibility.NAVIGATION_ONLY
            ),
        )
        for code, record_id in sorted(
            expected.items()
        )
    )

    entries = build_navigation(
        c, limited, now=now
    )

    actual_entries = tuple(
        (
            entry.record_id,
            entry.code,
            entry.visibility,
        )
        for entry in entries
    )

    assert actual_entries == expected_entries

    return entries


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("effect", EFFECTS)
def test_category_isolation(
    candidate, origin, kind, effect
):
    ensure_categories(candidate)

    grant(
        candidate, origin,
        "category", kind, effect,
    )

    rules = [
        ("category", kind, effect)
    ]

    compare_navigation(candidate, rules)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("record_id", range(1, 11))
@pytest.mark.parametrize("effect", EFFECTS)
def test_exact_record_isolation(
    candidate, origin, record_id, effect
):
    rows = fixture_records(candidate)

    assert record_id in {
        row[0] for row in rows
    }

    target = str(record_id)

    grant(
        candidate, origin,
        "record", target, effect,
    )

    compare_navigation(
        candidate,
        [("record", target, effect)],
    )


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize("kind", KINDS)
def test_category_allow_record_deny(
    candidate,
    allow_origin,
    deny_origin,
    kind,
):
    ensure_categories(candidate)

    target = str(
        next(
            row[0]
            for row in fixture_records(candidate)
            if row[2] == kind
        )
    )

    grant(
        candidate, allow_origin,
        "category", kind, "ALLOW",
    )

    grant(
        candidate, deny_origin,
        "record", target, "DENY",
    )

    compare_navigation(
        candidate,
        [
            ("category", kind, "ALLOW"),
            ("record", target, "DENY"),
        ],
    )


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize("kind", KINDS)
def test_record_allow_category_deny(
    candidate,
    allow_origin,
    deny_origin,
    kind,
):
    ensure_categories(candidate)

    target = str(
        next(
            row[0]
            for row in fixture_records(candidate)
            if row[2] == kind
        )
    )

    grant(
        candidate, allow_origin,
        "record", target, "ALLOW",
    )

    grant(
        candidate, deny_origin,
        "category", kind, "DENY",
    )

    compare_navigation(
        candidate,
        [
            ("record", target, "ALLOW"),
            ("category", kind, "DENY"),
        ],
    )


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize("kind", KINDS)
def test_same_category_conflict(
    candidate,
    allow_origin,
    deny_origin,
    kind,
):
    ensure_categories(candidate)

    grant(
        candidate, allow_origin,
        "category", kind, "ALLOW",
    )

    grant(
        candidate, deny_origin,
        "category", kind, "DENY",
    )

    compare_navigation(
        candidate,
        [
            ("category", kind, "ALLOW"),
            ("category", kind, "DENY"),
        ],
    )


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize("record_id", range(1, 11))
def test_same_record_conflict(
    candidate,
    allow_origin,
    deny_origin,
    record_id,
):
    target = str(record_id)

    grant(
        candidate, allow_origin,
        "record", target, "ALLOW",
    )

    grant(
        candidate, deny_origin,
        "record", target, "DENY",
    )

    compare_navigation(
        candidate,
        [
            ("record", target, "ALLOW"),
            ("record", target, "DENY"),
        ],
    )


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize("kind", KINDS)
def test_branch_allow_category_deny(
    candidate,
    allow_origin,
    deny_origin,
    kind,
):
    ensure_categories(candidate)

    grant(
        candidate, allow_origin,
        "branch", "ROOT", "ALLOW",
    )

    grant(
        candidate, deny_origin,
        "category", kind, "DENY",
    )

    compare_navigation(
        candidate,
        [
            ("branch", "ROOT", "ALLOW"),
            ("category", kind, "DENY"),
        ],
    )


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize("kind", KINDS)
def test_category_allow_branch_deny(
    candidate,
    allow_origin,
    deny_origin,
    kind,
):
    ensure_categories(candidate)

    grant(
        candidate, allow_origin,
        "category", kind, "ALLOW",
    )

    grant(
        candidate, deny_origin,
        "branch", "ROOT-01", "DENY",
    )

    compare_navigation(
        candidate,
        [
            ("category", kind, "ALLOW"),
            ("branch", "ROOT-01", "DENY"),
        ],
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", (
    ("category", "document"),
    ("record", "8"),
))
@pytest.mark.parametrize("lifecycle", (
    "EXPIRED",
    "PENDING",
))
def test_inactive_allow(
    candidate,
    origin,
    scope,
    target,
    lifecycle,
):
    grant(
        candidate, origin,
        scope, target, "ALLOW",
        lifecycle,
    )

    compare_navigation(candidate, [])


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", (
    ("category", "document"),
    ("record", "8"),
))
@pytest.mark.parametrize("lifecycle", (
    "EXPIRED",
    "PENDING",
))
def test_inactive_deny(
    candidate,
    origin,
    scope,
    target,
    lifecycle,
):
    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "branch", "ROOT", "ALLOW",
    )

    grant(
        candidate, origin,
        scope, target, "DENY",
        lifecycle,
    )

    compare_navigation(
        candidate,
        [("branch", "ROOT", "ALLOW")],
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", (
    ("category", "document"),
    ("record", "8"),
))
def test_allow_revocation(
    candidate, origin, scope, target
):
    c, admin, viewer, limited, now = candidate

    permission_id = grant(
        candidate, origin,
        scope, target, "ALLOW",
    )

    compare_navigation(
        candidate,
        [(scope, target, "ALLOW")],
    )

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
            "Category record revocation test",
        ),
    )

    compare_navigation(candidate, [])


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope,target", (
    ("category", "document"),
    ("record", "8"),
))
def test_deny_revocation(
    candidate, origin, scope, target
):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "branch", "ROOT", "ALLOW",
    )

    permission_id = grant(
        candidate, origin,
        scope, target, "DENY",
    )

    compare_navigation(
        candidate,
        [
            ("branch", "ROOT", "ALLOW"),
            (scope, target, "DENY"),
        ],
    )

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
            "Deny revocation test",
        ),
    )

    compare_navigation(
        candidate,
        [("branch", "ROOT", "ALLOW")],
    )


def test_category_department_deactivation(
    candidate
):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.DEPARTMENT,
        "category", "document", "ALLOW",
    )

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record", "8", "ALLOW",
    )

    compare_navigation(
        candidate,
        [
            ("category", "document", "ALLOW"),
            ("record", "8", "ALLOW"),
        ],
    )

    c.execute(
        """
        UPDATE main.departments
        SET is_active=0
        WHERE department_id=?
        """,
        (DEPARTMENT,),
    )

    compare_navigation(
        candidate,
        [("record", "8", "ALLOW")],
    )


@pytest.mark.parametrize("origin", ORIGINS)
def test_privileged_role_isolation(
    candidate, origin
):
    c, admin, viewer, limited, now = candidate

    ensure_categories(candidate)

    for kind in KINDS:
        grant(
            candidate, origin,
            "category", kind, "DENY",
        )

    rows = fixture_records(candidate)
    ids = tuple(row[0] for row in rows)

    for user in (admin, viewer):
        assert authorize_records_v9(
            c, user, ids, now=now
        ) == (True,) * len(ids)

    assert authorize_records_v9(
        c, limited, ids, now=now
    ) == (False,) * len(ids)


def test_duplicate_batch_identity(candidate):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record", "8", "ALLOW",
    )

    assert authorize_records_v9(
        c,
        limited,
        (8, 7, 8, 999, 8, 7),
        now=now,
    ) == (
        True, False, True,
        False, True, False,
    )


@pytest.mark.parametrize("invalid_id", (
    None,
    True,
    False,
    0,
    -1,
    "8",
    8.0,
    2**63,
))
def test_invalid_record_identity(
    candidate, invalid_id
):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "branch", "ROOT", "ALLOW",
    )

    assert authorize_records_v9(
        c,
        limited,
        (invalid_id, 8),
        now=now,
    ) == (False, True)


def test_deleted_record_permission_is_retired(
    candidate
):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record", "8", "ALLOW",
    )

    compare_navigation(
        candidate,
        [("record", "8", "ALLOW")],
    )

    c.execute(
        "DELETE FROM main.records WHERE id=8"
    )

    assert authorize_records_v9(
        c, limited, (8,), now=now
    ) == (False,)

    assert build_navigation(
        c, limited, now=now
    ) == ()

    with pytest.raises(Exception):
        c.execute(
            """
            INSERT INTO main.records
            (id,code,title,kind,platform,part,
             restricted,filename,stored)
            VALUES
            (8,'ROOT','Replacement','document',
             '','',0,NULL,NULL)
            """
        )


def test_category_permission_new_record(
    candidate
):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "category", "document", "ALLOW",
    )

    c.execute(
        """
        INSERT INTO main.records
        (id,code,title,kind,platform,part,
         restricted,filename,stored)
        VALUES
        (300,'ROOT','New document','document',
         '','',0,NULL,NULL)
        """
    )

    assert authorize_records_v9(
        c, limited, (300,), now=now
    ) == (True,)

    compare_navigation(
        candidate,
        [("category", "document", "ALLOW")],
    )


def test_record_permission_not_inherited(
    candidate
):
    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record", "1", "ALLOW",
    )

    compare_navigation(
        candidate,
        [("record", "1", "ALLOW")],
    )

    assert authorize_records_v9(
        c, limited, (1, 2, 3, 8), now=now
    ) == (
        True, False, False, False,
    )
