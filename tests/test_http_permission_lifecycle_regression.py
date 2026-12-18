"""Real HTTP permission lifecycle regression.

Uses the previously verified candidate FastAPI application,
real SessionManager and isolated file-backed SQLite database.
"""

from datetime import datetime, timedelta, timezone

import pytest

from backend.database.transactions import write_transaction

from backend.permissions.model import (
    PermissionOrigin,
    PermissionRule,
    PermissionScope,
    PermissionEffect,
)

from backend.permissions.identity_renewal import (
    grant_permission_by_identity,
)

from backend.permissions.department_repository import (
    change_department_status,
    insert_department,
)

from backend.permissions.department_association import (
    assign_user_department,
)

from test_http_permission_listing import (
    environment,
    headers,
    grant,
    listing,
    revoke,
    permission_rows,
)

ORIGINS = ("individual", "department")


def successful(response):
    assert response.status_code == 200, response.text
    return response.json()


def search(e, actor="limited"):
    return successful(
        e.client.get(
            "/api/records",
            headers=headers(e, actor),
        )
    )


def visible_ids(e, actor="limited"):
    return {
        item["record_id"]
        for item in search(e, actor)["search"]["items"]
    }


def snapshot(e):
    return {
        table: tuple(
            tuple(row)
            for row in e.c.execute(
                f"SELECT * FROM {table} ORDER BY 1"
            )
        )
        for table in (
            "individual_permissions_v2",
            "department_permissions",
            "individual_permission_revocations",
            "department_permission_revocations",
        )
    }


def grant_at(
    e,
    origin,
    effect,
    created_at,
    expires_at,
    scope="record",
    target="2",
):
    parsed_origin = PermissionOrigin(origin)

    subject = (
        e.identities["limited"]
        if origin == "individual"
        else e.department_id
    )

    rule = PermissionRule(
        PermissionScope(scope),
        target,
        PermissionEffect(effect),
        parsed_origin,
    )

    with write_transaction(e.c):
        result = grant_permission_by_identity(
            e.c,
            e.identities["admin"],
            subject,
            rule,
            reason="Controlled lifecycle boundary",
            now=created_at,
            expires_at=expires_at,
        )

    return (
        result.permission_id
        if origin == "individual"
        else result
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "scope,target",
    [
        ("record", "2"),
        ("branch", "ROOT"),
        ("category", "document"),
    ],
)
def test_http_grant_and_revoke_visibility(
    environment, origin, scope, target
):
    e = environment

    assert visible_ids(e) == set()

    result = successful(
        grant(e, origin, "ALLOW", scope, target)
    )

    assert 2 in visible_ids(e)

    if scope == "record":
        assert visible_ids(e) == {2}

    successful(
        revoke(e, origin, result["permission_id"])
    )

    body = search(e)

    assert body["search"]["total"] == 0
    assert body["search"]["items"] == []
    assert body["navigation"] == []


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize(
    "deny_scope,deny_target",
    [
        ("record", "2"),
        ("branch", "ROOT"),
        ("category", "document"),
    ],
)
def test_http_cross_origin_deny_precedence(
    environment,
    allow_origin,
    deny_origin,
    deny_scope,
    deny_target,
):
    e = environment

    successful(grant(e, allow_origin, "ALLOW"))

    assert visible_ids(e) == {2}

    denied = successful(
        grant(
            e,
            deny_origin,
            "DENY",
            deny_scope,
            deny_target,
        )
    )

    assert visible_ids(e) == set()
    assert search(e)["navigation"] == []

    successful(
        revoke(
            e,
            deny_origin,
            denied["permission_id"],
        )
    )

    assert visible_ids(e) == {2}


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
@pytest.mark.parametrize("actor", ["admin", "viewer"])
def test_admin_viewer_access_independent_of_rules(
    environment, origin, effect, actor
):
    e = environment

    before = visible_ids(e, actor)

    assert 2 in before

    successful(grant(e, origin, effect))

    assert visible_ids(e, actor) == before


@pytest.mark.parametrize("origin", ORIGINS)
def test_http_revoked_allow_history(environment, origin):
    e = environment

    result = successful(grant(e, origin))

    assert visible_ids(e) == {2}

    successful(
        revoke(e, origin, result["permission_id"])
    )

    assert visible_ids(e) == set()

    body = successful(listing(e))

    rows = permission_rows(body, origin)

    assert len(rows) == 1
    assert rows[0]["lifecycle_status"] == "REVOKED"
    assert rows[0]["target_state"] == "ACTIVE"
    assert body["effective_access_evaluated"] is False


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
def test_expired_permission_history(
    environment, origin, effect
):
    e = environment

    now = datetime.now(timezone.utc)

    if effect == "DENY":
        successful(
            grant(
                e,
                "department"
                if origin == "individual"
                else "individual",
            "ALLOW",
        )
    )

    identity = grant_at(
        e,
        origin,
        effect,
        now - timedelta(days=2),
        now - timedelta(days=1),
    )

    body = successful(listing(e))

    rows = permission_rows(body, origin)

    row = next(
        item
        for item in rows
        if item["permission_id"] == identity
    )

    assert row["lifecycle_status"] == "EXPIRED"
    assert row["target_state"] == "ACTIVE"

    expected = {2} if effect == "DENY" else set()

    assert visible_ids(e) == expected


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
def test_future_permission_not_yet_effective(
    environment, origin, effect
):
    e = environment

    now = datetime.now(timezone.utc)

    if effect == "DENY":
        successful(
            grant(
                e,
                "department"
                if origin == "individual"
                else "individual",
                "ALLOW",
            )
        )

    identity = grant_at(
        e,
        origin,
        effect,
        now + timedelta(days=1),
        now + timedelta(days=2),
    )

    body = successful(listing(e))

    row = next(
        item
        for item in permission_rows(body, origin)
        if item["permission_id"] == identity
    )

    assert row["lifecycle_status"] == "PENDING"

    expected = {2} if effect == "DENY" else set()

    assert visible_ids(e) == expected


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "scope,target,record_id",
    [
        ("record", "2", 2),
        ("branch", "ROOT", 1),
    ],
)
def test_retired_target_history(
    environment, origin, scope, target, record_id
):
    e = environment

    result = successful(
        grant(e, origin, "ALLOW", scope, target)
    )

    with write_transaction(e.c):
        if scope == "branch":
            e.c.execute(
                "DELETE FROM records WHERE id=2"
            )

        e.c.execute(
            "DELETE FROM records WHERE id=?",
            (record_id,),
        )

    body = successful(listing(e))

    row = next(
        item
        for item in permission_rows(body, origin)
        if item["permission_id"] == result["permission_id"]
    )

    assert row["target_state"] == "RETIRED"
    assert row["bound_record_id"] == record_id
    assert row["lifecycle_status"] == "ACTIVE"
    assert body["effective_access_evaluated"] is False

    assert record_id not in visible_ids(e)


@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
def test_department_deactivation_next_request(
    environment, effect
):
    e = environment

    if effect == "DENY":
        successful(grant(e, "individual", "ALLOW"))

    successful(grant(e, "department", effect))

    assert visible_ids(e) == (
        {2} if effect == "ALLOW" else set()
    )

    with write_transaction(e.c):
        change_department_status(
            e.c,
            e.identities["admin"],
            e.department_id,
            False,
        )

    assert visible_ids(e) == (
        set() if effect == "ALLOW" else {2}
    )

    body = successful(listing(e))

    assert body["department"]["is_active"] is False
    assert body["department"]["membership_eligible"] is False

    assert len(body["department_permissions"]) == 1


@pytest.mark.parametrize("personal_allow", [False, True])
def test_department_transfer_next_request(
    environment, personal_allow
):
    e = environment

    successful(grant(e, "department", "ALLOW"))

    if personal_allow:
        successful(grant(e, "individual", "ALLOW"))

    assert visible_ids(e) == {2}

    with write_transaction(e.c):
        department = insert_department(
            e.c,
            e.identities["admin"],
            "New Engineering Department",
        )

        assign_user_department(
            e.c,
            e.identities["admin"],
            e.identities["limited"],
            department.department_id,
        )

    assert visible_ids(e) == (
        {2} if personal_allow else set()
    )

    body = successful(listing(e))

    assert (
        body["department"]["department_id"]
        == department.department_id
    )

    assert body["department_permissions"] == []

    assert len(body["individual_permissions"]) == (
        1 if personal_allow else 0
    )


@pytest.mark.parametrize("mode", [
    "revoked",
    "idle_expired",
    "absolute_expired",
    "disabled",
])
def test_invalid_limited_session_after_grant(
    environment, mode
):
    e = environment

    successful(grant(e, "individual", "ALLOW"))

    assert visible_ids(e) == {2}

    if mode == "revoked":
        e.manager.revoke(e.tokens["limited"])

    elif mode == "idle_expired":
        e.clock[0] += 11

    elif mode == "absolute_expired":
        e.clock[0] += 31

    elif mode == "disabled":
        with write_transaction(e.c):
            e.c.execute(
                "UPDATE users SET digest='!disabled' "
                "WHERE user_id=?",
                (e.identities["limited"],),
            )

    response = e.client.get(
        "/api/records",
        headers=headers(e, "limited"),
    )

    assert response.status_code == 401

    assert "items" not in response.json()
    assert "navigation" not in response.json()
    assert not e.c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("actor", ["viewer", "limited"])
def test_http_non_admin_revocation(
    environment, origin, actor
):
    e = environment

    result = successful(grant(e, origin))

    before = snapshot(e)

    response = e.client.delete(
        "/api/permissions/" + str(
            result["permission_id"]
        ),
        headers=headers(e, actor),
        params={
            "origin": origin,
            "reason": "Unauthorized attempt",
        },
    )

    assert response.status_code == 403

    assert snapshot(e) == before
    assert visible_ids(e) == {2}
    assert not e.c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
def test_revoked_admin_cannot_grant(
    environment, origin
):
    e = environment

    before = snapshot(e)

    e.manager.revoke(e.tokens["admin"])

    response = grant(e, origin)

    assert response.status_code == 401
    assert snapshot(e) == before
    assert not e.c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
def test_revoked_admin_cannot_revoke(
    environment, origin
):
    e = environment

    result = successful(grant(e, origin))

    before = snapshot(e)

    e.manager.revoke(e.tokens["admin"])

    response = revoke(
        e, origin, result["permission_id"]
    )

    assert response.status_code == 401
    assert snapshot(e) == before
    assert visible_ids(e) == {2}


@pytest.mark.parametrize("origin", ORIGINS)
def test_http_duplicate_grant_preserves_state(
    environment, origin
):
    e = environment

    successful(grant(e, origin))

    before = snapshot(e)

    response = grant(e, origin)

    assert response.status_code == 503

    assert snapshot(e) == before
    assert visible_ids(e) == {2}
    assert not e.c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
def test_http_renewal_after_revocation(
    environment, origin
):
    e = environment

    first = successful(grant(e, origin))

    successful(
        revoke(e, origin, first["permission_id"])
    )

    second = successful(grant(e, origin))

    assert (
        second["permission_id"]
        > first["permission_id"]
    )

    rows = permission_rows(
        successful(listing(e)),
        origin,
    )

    assert len(rows) == 2

    statuses = {
        row["permission_id"]: row["lifecycle_status"]
        for row in rows
    }

    assert statuses == {
        first["permission_id"]: "REVOKED",
        second["permission_id"]: "ACTIVE",
    }

    assert visible_ids(e) == {2}


def test_read_operations_do_not_mutate_permissions(
    environment
):
    e = environment

    successful(grant(e, "individual"))
    successful(grant(e, "department", "DENY"))

    before = snapshot(e)

    for actor in ("admin", "viewer", "limited"):
        search(e, actor)

    for subject in ("admin", "viewer", "limited"):
        successful(listing(e, subject))

    assert snapshot(e) == before
    assert not e.c.in_transaction


def test_database_integrity_after_http_lifecycle(
    environment
):
    e = environment

    for origin in ORIGINS:
        result = successful(grant(e, origin))

        successful(
            revoke(
                e,
                origin,
                result["permission_id"],
            )
        )

    assert visible_ids(e) == set()

    assert tuple(
        e.c.execute("PRAGMA integrity_check").fetchone()
    ) == ("ok",)

    assert e.c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    assert not e.c.in_transaction
