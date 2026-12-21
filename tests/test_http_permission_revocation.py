"""Extended HTTP authorization lifecycle regression."""

import pytest

from test_secure_file_http import (
    http_case,
    request,
    assert_protected_error,
    PDF,
)

from test_session_file_integration import (
    file_case,
    grant,
    revoke,
    target_for,
)

from test_session_bound_permissions import session_case


# HTTP integration requires a fully published Unified V5
# database, unlike the unpublished batch-engine candidate.
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace

from test_migration_v5_schema import v4

from test_batch_authorization_v9 import (
    DEPARTMENT,
    stamp,
)

from backend.database.unified_migration_v5 import (
    migrate_unified_v5,
    schema_state,
    verify_unified_v5,
)

@pytest.fixture(params=(0, 1))
def candidate(request):

    fixture = v4.__wrapped__(
        SimpleNamespace(param=request.param)
    )

    c = next(fixture)

    try:
        c.execute("DELETE FROM main.user_permissions")

        admin = c.execute(
            "SELECT user_id FROM main.users "
            "WHERE role='01' LIMIT 1"
        ).fetchone()[0]

        limited = c.execute(
            "SELECT user_id FROM main.users "
            "WHERE role='03' LIMIT 1"
        ).fetchone()[0]

        c.execute(
            "INSERT INTO main.users(name,role,salt,digest) "
            "SELECT 'v8_viewer','02',salt,digest "
            "FROM main.users WHERE user_id=?",
            (admin,),
        )

        viewer = c.execute(
            "SELECT user_id FROM main.users "
            "WHERE name='v8_viewer'"
        ).fetchone()[0]

        records = (
            (3, "ROOT-01", "topic"),
            (4, "ROOT-01", "document"),
            (5, "ROOT-02", "topic"),
            (6, "ROOT-02", "document"),
            (7, "ROOT-01-01", "topic"),
            (8, "ROOT-01-01", "image"),
            (9, "ROOT-010", "topic"),
            (10, "ROOT-010", "document"),
        )

        c.executemany(
            """
            INSERT INTO main.records
            (id,code,title,kind,platform,part,
             restricted,filename,stored)
            VALUES (?,?,?,?,?,?,?,?,?)
            """,
            (
                (
                    rid, code, f"Record {rid}", kind,
                    "", "", 0, None, None,
                )
                for rid, code, kind in records
            ),
        )

        now = datetime.now(timezone.utc)
        created = now - timedelta(days=2)

        assert c.in_transaction
        assert schema_state(c) == "V4"

        migrate_unified_v5(c)

        assert schema_state(c) == "UNIFIED_V5"

        verify_unified_v5(c)

        assert c.execute(
            "PRAGMA main.integrity_check"
        ).fetchone()[0] == "ok"

        assert not c.execute(
            "PRAGMA main.foreign_key_check"
        ).fetchall()

        c.execute(
            """
            INSERT INTO main.departments
            (department_id,name,name_key,description,
             is_active,created_by,created_at,updated_at)
            VALUES (?,?,?,?,?,?,?,?)
            """,
            (
                DEPARTMENT,
                "V8 Test",
                "v8 test",
                "",
                1,
                admin,
                stamp(created),
                stamp(created),
            ),
        )

        c.execute(
            "UPDATE main.users "
            "SET department_id=? WHERE user_id=?",
            (DEPARTMENT, limited),
        )

        yield c, admin, viewer, limited, now

    finally:
        fixture.close()


from backend.database.transactions import write_transaction

from backend.permissions.model import (
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
)

MODES = ("preview", "download")
ORIGINS = tuple(PermissionOrigin)
SCOPES = tuple(PermissionScope)


def allow(case, origin, scope):
    return grant(
        case,
        origin,
        scope,
        target_for(case, scope),
        PermissionEffect.ALLOW,
    )


def deny(case, origin, scope):
    return grant(
        case,
        origin,
        scope,
        target_for(case, scope),
        PermissionEffect.DENY,
    )


def assert_allowed(case, mode, role="limited"):
    previous = len(case["handles"])

    response = request(case, role, mode=mode)

    assert response.status_code == 200
    assert response.content == PDF
    assert len(case["handles"]) == previous + 1
    assert case["handles"][-1].closed
    assert "no-store" in response.headers["cache-control"]

    return response


def assert_denied(case, mode, role="limited"):
    previous = len(case["handles"])

    response = request(case, role, mode=mode)

    assert_protected_error(response, 404)
    assert len(case["handles"]) == previous

    return response


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("mode", MODES)
def test_revoke_every_permission_scope(
    http_case, origin, scope, mode
):
    assert_denied(http_case, mode)

    permission_id = allow(http_case, origin, scope)

    assert_allowed(http_case, mode)

    revoke(http_case, origin, permission_id)

    assert_denied(http_case, mode)

    other_mode = (
        "download" if mode == "preview"
        else "preview"
    )

    assert_denied(http_case, other_mode)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("mode", MODES)
def test_revoke_and_renew(
    http_case, origin, scope, mode
):
    first_id = allow(http_case, origin, scope)

    assert_allowed(http_case, mode)

    revoke(http_case, origin, first_id)

    assert_denied(http_case, mode)

    second_id = allow(http_case, origin, scope)

    assert second_id != first_id

    assert_allowed(http_case, mode)

    revoke(http_case, origin, second_id)

    assert_denied(http_case, mode)


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize("deny_scope", SCOPES)
@pytest.mark.parametrize("mode", MODES)
def test_deny_insertion_and_revocation(
    http_case,
    allow_origin,
    deny_origin,
    deny_scope,
    mode,
):
    allow_id = allow(
        http_case,
        allow_origin,
        PermissionScope.RECORD,
    )

    assert_allowed(http_case, mode)

    deny_id = deny(
        http_case,
        deny_origin,
        deny_scope,
    )

    assert_denied(http_case, mode)

    revoke(http_case, deny_origin, deny_id)

    assert_allowed(http_case, mode)

    revoke(http_case, allow_origin, allow_id)

    assert_denied(http_case, mode)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("first_origin", ORIGINS)
@pytest.mark.parametrize("mode", MODES)
def test_independent_grants_survive_partial_revocation(
    http_case, scope, first_origin, mode
):
    second_origin = (
        PermissionOrigin.DEPARTMENT
        if first_origin is PermissionOrigin.INDIVIDUAL
        else PermissionOrigin.INDIVIDUAL
    )

    first_id = allow(
        http_case, first_origin, scope
    )

    second_id = allow(
        http_case, second_origin, scope
    )

    assert_allowed(http_case, mode)

    revoke(http_case, first_origin, first_id)

    assert_allowed(http_case, mode)

    revoke(http_case, second_origin, second_id)

    assert_denied(http_case, mode)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("mode", MODES)
def test_repeated_requests_after_revocation(
    http_case, origin, mode
):
    permission_id = allow(
        http_case,
        origin,
        PermissionScope.RECORD,
    )

    for _ in range(3):
        assert_allowed(http_case, mode)

    revoke(http_case, origin, permission_id)

    for _ in range(5):
        assert_denied(http_case, mode)

    assert_allowed(http_case, mode, "admin")
    assert_allowed(http_case, mode, "viewer")


@pytest.mark.parametrize("mode", MODES)
def test_department_removal_revokes_department_access(
    http_case, mode
):
    allow(
        http_case,
        PermissionOrigin.DEPARTMENT,
        PermissionScope.RECORD,
    )

    assert_allowed(http_case, mode)

    with write_transaction(http_case["c"]):
        result = http_case["c"].execute(
            """
            UPDATE main.users
            SET department_id=NULL
            WHERE user_id=?
            """,
            (http_case["limited"],),
        )

        assert result.rowcount == 1

    assert_denied(http_case, mode)


@pytest.mark.parametrize("mode", MODES)
def test_department_removal_preserves_individual_access(
    http_case, mode
):
    allow(
        http_case,
        PermissionOrigin.DEPARTMENT,
        PermissionScope.RECORD,
    )

    individual_id = allow(
        http_case,
        PermissionOrigin.INDIVIDUAL,
        PermissionScope.RECORD,
    )

    assert_allowed(http_case, mode)

    with write_transaction(http_case["c"]):
        result = http_case["c"].execute(
            """
            UPDATE main.users
            SET department_id=NULL
            WHERE user_id=?
            """,
            (http_case["limited"],),
        )

        assert result.rowcount == 1

    assert_allowed(http_case, mode)

    revoke(
        http_case,
        PermissionOrigin.INDIVIDUAL,
        individual_id,
    )

    assert_denied(http_case, mode)


@pytest.mark.parametrize("mode", MODES)
def test_department_deactivation_revokes_access(
    http_case, mode
):
    allow(
        http_case,
        PermissionOrigin.DEPARTMENT,
        PermissionScope.RECORD,
    )

    assert_allowed(http_case, mode)

    with write_transaction(http_case["c"]):
        result = http_case["c"].execute(
            """
            UPDATE main.departments
            SET is_active=0
            WHERE department_id=(
                SELECT department_id
                FROM main.users
                WHERE user_id=?
            )
            """,
            (http_case["limited"],),
        )

        assert result.rowcount == 1

    assert_denied(http_case, mode)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("mode", MODES)
def test_disabled_limited_user_loses_file_access(
    http_case, origin, mode
):
    allow(
        http_case,
        origin,
        PermissionScope.RECORD,
    )

    assert_allowed(http_case, mode)

    with write_transaction(http_case["c"]):
        result = http_case["c"].execute(
            """
            UPDATE main.users
            SET digest='!disabled'
            WHERE user_id=?
            """,
            (http_case["limited"],),
        )

        assert result.rowcount == 1

    previous = len(http_case["handles"])

    response = request(
        http_case, "limited", mode=mode
    )

    assert response.status_code in (401, 403)

    assert_protected_error(
        response, response.status_code
    )

    assert len(http_case["handles"]) == previous


@pytest.mark.parametrize("mode", MODES)
def test_viewer_demotion_blocks_previous_access(
    http_case, mode
):
    assert_allowed(http_case, mode, "viewer")

    with write_transaction(http_case["c"]):
        result = http_case["c"].execute(
            """
            UPDATE main.users
            SET role='03'
            WHERE user_id=?
            """,
            (http_case["viewer"],),
        )

        assert result.rowcount == 1

    previous = len(http_case["handles"])

    response = request(
        http_case, "viewer", mode=mode
    )

    assert response.status_code in (401, 403, 404)

    assert_protected_error(
        response, response.status_code
    )

    assert len(http_case["handles"]) == previous


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("scope", SCOPES)
def test_preview_download_share_revocation(
    http_case, origin, scope
):
    permission_id = allow(
        http_case, origin, scope
    )

    assert_allowed(http_case, "preview")
    assert_allowed(http_case, "download")

    revoke(http_case, origin, permission_id)

    assert_denied(http_case, "preview")
    assert_denied(http_case, "download")


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("mode", MODES)
def test_revocation_survives_conditional_headers(
    http_case, origin, mode
):
    permission_id = allow(
        http_case,
        origin,
        PermissionScope.RECORD,
    )

    assert_allowed(http_case, mode)

    revoke(http_case, origin, permission_id)

    previous = len(http_case["handles"])

    response = request(
        http_case,
        "limited",
        mode=mode,
        headers={
            "Authorization":
                "Bearer " + http_case["tokens"]["limited"],
            "Range": "bytes=0-10",
            "If-None-Match": "*",
            "If-Modified-Since":
                "Wed, 01 Jan 2025 00:00:00 GMT",
        },
    )

    assert_protected_error(response, 404)

    assert len(http_case["handles"]) == previous
    assert "content-range" not in response.headers
