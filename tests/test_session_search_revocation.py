"""Real session integration for protected search and navigation."""

import pytest

from fastapi import HTTPException

from test_secure_file_http import http_case
from test_session_file_integration import (
    file_case,
    grant,
    revoke,
    target_for,
)
from test_session_bound_permissions import session_case
from test_batch_authorization_v9 import candidate

from backend.database.transactions import write_transaction

from backend.permissions.model import (
    PermissionOrigin,
    PermissionEffect,
    PermissionScope,
)

from backend.documents.protected_search_navigation import (
    search_session_records,
    session_navigation,
    session_search_with_navigation,
)

ORIGINS = tuple(PermissionOrigin)

MODES = (
    "search",
    "navigation",
    "combined",
)

QUERIES = (
    "",
    "ROOT",
    "PRIVATE-UNAUTHORIZED-RECORD",
)


def execute(case, role="limited", mode="combined", **kwargs):

    c = case["c"]
    token = case["tokens"][role]

    assert not c.in_transaction

    try:

        if mode == "search":

            return search_session_records(
                c,
                token,
                **kwargs,
            )

        if mode == "navigation":

            return session_navigation(
                c,
                token,
            )

        return session_search_with_navigation(
            c,
            token,
            **kwargs,
        )

    finally:

        assert not c.in_transaction


def search_ids(page):

    return tuple(
        item.record_id
        for item in page.items
    )


def assert_empty(result, mode):

    if mode == "navigation":

        assert result == ()
        return

    page = (
        result.search
        if mode == "combined"
        else result
    )

    assert page.total == 0
    assert page.items == ()
    assert page.has_more is False

    if mode == "combined":

        assert result.navigation == ()


def grant_access(case, origin, scope, effect):

    return grant(
        case,
        origin,
        scope,
        target_for(case, scope),
        effect,
    )


@pytest.mark.parametrize("mode", MODES)
def test_real_session_default_deny(http_case, mode):

    result = execute(
        http_case,
        mode=mode,
    )

    assert_empty(result, mode)


@pytest.mark.parametrize("role", ("admin", "viewer"))
@pytest.mark.parametrize("mode", MODES)
def test_real_full_role_session(http_case, role, mode):

    result = execute(
        http_case,
        role=role,
        mode=mode,
    )

    record_id = http_case["record_id"]

    if mode == "navigation":

        assert result
        assert all(
            item.visibility == "FULL_ACCESS"
            for item in result
        )

    elif mode == "search":

        assert record_id in search_ids(result)

    else:

        assert record_id in search_ids(result.search)
        assert result.navigation

        assert all(
            item.visibility == "FULL_ACCESS"
            for item in result.navigation
        )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("mode", MODES)
def test_real_session_grant_revoke(
    http_case, origin, mode
):

    case = http_case

    permission_id = grant_access(
        case,
        origin,
        PermissionScope.RECORD,
        PermissionEffect.ALLOW,
    )

    before = execute(case, mode=mode)

    if mode == "navigation":

        assert before

    elif mode == "search":

        assert search_ids(before) == (
            case["record_id"],
        )

        assert before.total == 1

    else:

        assert search_ids(before.search) == (
            case["record_id"],
        )

        assert before.search.total == 1
        assert before.navigation

    revoke(
        case,
        origin,
        permission_id,
    )

    for _ in range(3):

        after = execute(
            case,
            mode=mode,
        )

        assert_empty(after, mode)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "scope",
    tuple(PermissionScope),
)
def test_scope_revocation_same_session(
    http_case, origin, scope
):

    case = http_case

    permission_id = grant_access(
        case,
        origin,
        scope,
        PermissionEffect.ALLOW,
    )

    before = execute(case)

    assert case["record_id"] in search_ids(
        before.search
    )

    assert before.navigation

    revoke(
        case,
        origin,
        permission_id,
    )

    after = execute(case)

    assert_empty(after, "combined")


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
def test_new_deny_overrides_existing_session(
    http_case,
    allow_origin,
    deny_origin,
):

    case = http_case

    grant_access(
        case,
        allow_origin,
        PermissionScope.RECORD,
        PermissionEffect.ALLOW,
    )

    before = execute(case)

    assert search_ids(before.search) == (
        case["record_id"],
    )

    deny_id = grant_access(
        case,
        deny_origin,
        PermissionScope.RECORD,
        PermissionEffect.DENY,
    )

    denied = execute(case)

    assert_empty(denied, "combined")

    revoke(
        case,
        deny_origin,
        deny_id,
    )

    restored = execute(case)

    assert restored == before


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("query", QUERIES)
@pytest.mark.parametrize("offset", (0, 1, 10))
def test_revocation_clears_counts_and_filters(
    http_case, origin, query, offset
):

    case = http_case

    permission_id = grant_access(
        case,
        origin,
        PermissionScope.RECORD,
        PermissionEffect.ALLOW,
    )

    before = execute(
        case,
        query=query,
        offset=offset,
        limit=1,
    )

    assert before.search.total <= 1

    assert all(
        item.record_id == case["record_id"]
        for item in before.search.items
    )

    revoke(
        case,
        origin,
        permission_id,
    )

    after = execute(
        case,
        query=query,
        offset=offset,
        limit=1,
    )

    assert_empty(after, "combined")

    assert after.search.offset == offset
    assert after.search.limit == 1


@pytest.mark.parametrize("mode", MODES)
def test_department_membership_removal(
    http_case, mode
):

    case = http_case

    grant_access(
        case,
        PermissionOrigin.DEPARTMENT,
        PermissionScope.RECORD,
        PermissionEffect.ALLOW,
    )

    assert execute(case).search.total == 1

    with write_transaction(case["c"]):

        case["c"].execute(
            "UPDATE main.users "
            "SET department_id=NULL "
            "WHERE user_id=?",
            (case["limited"],),
        )

    after = execute(case, mode=mode)

    assert_empty(after, mode)


@pytest.mark.parametrize("mode", MODES)
def test_department_deactivation(
    http_case, mode
):

    case = http_case

    grant_access(
        case,
        PermissionOrigin.DEPARTMENT,
        PermissionScope.RECORD,
        PermissionEffect.ALLOW,
    )

    assert execute(case).search.total == 1

    with write_transaction(case["c"]):

        cursor = case["c"].execute(
            """
            UPDATE main.departments
            SET is_active=0
            WHERE department_id=(
                SELECT department_id
                FROM main.users
                WHERE user_id=?
            )
            """,
            (case["limited"],),
        )

        assert cursor.rowcount == 1

    after = execute(case, mode=mode)

    assert_empty(after, mode)


@pytest.mark.parametrize("mode", MODES)
def test_individual_access_survives_department_removal(
    http_case, mode
):

    case = http_case

    for origin in ORIGINS:

        grant_access(
            case,
            origin,
            PermissionScope.RECORD,
            PermissionEffect.ALLOW,
        )

    before = execute(
        case,
        mode=mode,
    )

    with write_transaction(case["c"]):

        case["c"].execute(
            "UPDATE main.users "
            "SET department_id=NULL "
            "WHERE user_id=?",
            (case["limited"],),
        )

    after = execute(
        case,
        mode=mode,
    )

    assert after == before


@pytest.mark.parametrize("mode", MODES)
def test_disabled_session_rejected(http_case, mode):

    case = http_case

    grant_access(
        case,
        PermissionOrigin.INDIVIDUAL,
        PermissionScope.RECORD,
        PermissionEffect.ALLOW,
    )

    assert execute(case).search.total == 1

    with write_transaction(case["c"]):

        cursor = case["c"].execute(
            "UPDATE main.users "
            "SET digest='!disabled' "
            "WHERE user_id=?",
            (case["limited"],),
        )

        assert cursor.rowcount == 1

    with pytest.raises(HTTPException) as error:

        execute(case, mode=mode)

    assert error.value.status_code in (401, 403)


@pytest.mark.parametrize("mode", MODES)
def test_viewer_demotion_same_session(
    http_case, mode
):

    case = http_case

    before = execute(
        case,
        role="viewer",
    )

    assert before.search.total > 0

    with write_transaction(case["c"]):

        cursor = case["c"].execute(
            "UPDATE main.users "
            "SET role='03' "
            "WHERE user_id=?",
            (case["viewer"],),
        )

        assert cursor.rowcount == 1

    try:

        after = execute(
            case,
            role="viewer",
            mode=mode,
        )

    except HTTPException as error:

        assert error.status_code in (401, 403)

    else:

        assert_empty(after, mode)


@pytest.mark.parametrize(
    "token",
    (
        None,
        "",
        "invalid-token",
        "expired-or-unknown-token",
    ),
)
@pytest.mark.parametrize("mode", MODES)
def test_invalid_session_never_returns_metadata(
    http_case, token, mode
):

    c = http_case["c"]

    with pytest.raises(HTTPException) as error:

        if mode == "search":

            search_session_records(c, token)

        elif mode == "navigation":

            session_navigation(c, token)

        else:

            session_search_with_navigation(c, token)

    assert error.value.status_code in (401, 403)
    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
def test_hidden_metadata_same_session(
    http_case, origin
):

    case = http_case

    grant_access(
        case,
        origin,
        PermissionScope.RECORD,
        PermissionEffect.ALLOW,
    )

    before = execute(case)

    secret = "PRIVATE-UNAUTHORIZED-RECORD"

    with write_transaction(case["c"]):

        cursor = case["c"].execute(
            """
            UPDATE main.records
            SET title=?,platform=?,part=?
            WHERE id=?
            """,
            (
                secret,
                secret,
                secret,
                case["other_id"],
            ),
        )

        assert cursor.rowcount == 1

    after = execute(case)

    assert after == before
    assert secret not in repr(after)

    filtered = execute(
        case,
        query=secret,
    )

    assert filtered.search.total == 0
    assert filtered.search.items == ()

    assert filtered.navigation == before.navigation


@pytest.mark.parametrize("origin", ORIGINS)
def test_navigation_only_metadata_not_searchable(
    http_case, origin
):

    case = http_case

    grant_access(
        case,
        origin,
        PermissionScope.RECORD,
        PermissionEffect.ALLOW,
    )

    before = execute(case)

    ancestors = tuple(
        item.record_id
        for item in before.navigation
        if item.visibility == "NAVIGATION_ONLY"
    )

    assert ancestors

    secret = "PRIVATE-ANCESTOR-TITLE"

    with write_transaction(case["c"]):

        for record_id in ancestors:

            case["c"].execute(
                "UPDATE main.records "
                "SET title=? WHERE id=?",
                (secret, record_id),
            )

    after = execute(case)

    assert before == after
    assert secret not in repr(after)

    filtered = execute(
        case,
        query=secret,
    )

    assert filtered.search.total == 0
    assert filtered.search.items == ()
    assert filtered.navigation == before.navigation


@pytest.mark.parametrize("origin", ORIGINS)
def test_storage_identifier_not_exposed(
    http_case, origin
):

    case = http_case

    grant_access(
        case,
        origin,
        PermissionScope.RECORD,
        PermissionEffect.ALLOW,
    )

    stored = case["c"].execute(
        "SELECT stored FROM main.records "
        "WHERE id=?",
        (case["record_id"],),
    ).fetchone()[0]

    assert type(stored) is str
    assert stored

    result = execute(case)

    assert stored not in repr(result)
    assert result.search.total == 1
