from dataclasses import asdict
from types import SimpleNamespace

import pytest

from fastapi import HTTPException

from test_batch_authorization_v9 import (
    candidate,
    grant,
    stamp,
    DEPARTMENT,
)

from backend.permissions.model import (
    PermissionOrigin,
)

from backend.permissions.permission_lifecycle import (
    table_names,
)

from backend.permissions.navigation import (
    NavigationEntry,
    NavigationVisibility,
)

from backend.documents import (
    protected_search_navigation as module,
)

from backend.documents.permission_aware_search import (
    SearchValidationError,
)

ORIGINS = tuple(PermissionOrigin)

TOPICS = {1, 3, 5, 7, 9}

ORDER = (1, 2, 3, 4, 7, 8, 9, 10, 5, 6)

FULL = NavigationVisibility.FULL_ACCESS.value
NAV = NavigationVisibility.NAVIGATION_ONLY.value

PATHS = {
    1: {1},
    2: {1},
    3: {1, 3},
    4: {1, 3},
    5: {1, 5},
    6: {1, 5},
    7: {1, 3, 7},
    8: {1, 3, 7},
    9: {1, 9},
    10: {1, 9},
}


def execute(data, role="limited", query="", **kwargs):

    c, admin, viewer, limited, now = data

    user_id = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }[role]

    kwargs.setdefault("now", now)

    return module.search_with_navigation(
        c,
        user_id,
        query,
        **kwargs,
    )


def search_ids(result):

    return tuple(
        item.record_id
        for item in result.search.items
    )


def nav_map(result):

    return {
        item.record_id: item.visibility
        for item in result.navigation
    }


def assert_empty(result):

    assert result.search.items == ()
    assert result.search.total == 0
    assert result.navigation == ()


def revoke(data, origin, permission_id):

    c, admin, viewer, limited, now = data

    _, table = table_names(origin)

    c.execute(
        f"""
        INSERT INTO main.{table}
        (permission_id,revoked_by,revoked_at,reason)
        VALUES (?,?,?,?)
        """,
        (
            permission_id,
            admin,
            stamp(now),
            "Navigation security regression",
        ),
    )


@pytest.mark.parametrize("role", ("admin", "viewer"))
def test_full_role_navigation(candidate, role):

    result = execute(candidate, role)

    assert search_ids(result) == ORDER

    assert nav_map(result) == {
        record_id: FULL
        for record_id in TOPICS
    }


@pytest.mark.parametrize(
    "query",
    ("", "ROOT", "Record 8", "Document", "%", "_"),
)
def test_default_deny(candidate, query):

    assert_empty(
        execute(candidate, query=query)
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("record_id", range(1, 11))
def test_exact_record_navigation(
    candidate, origin, record_id
):

    grant(
        candidate,
        origin,
        "record",
        str(record_id),
        "ALLOW",
    )

    result = execute(candidate)

    assert search_ids(result) == (record_id,)
    assert result.search.total == 1

    expected = {
        topic_id: (
            FULL if topic_id == record_id else NAV
        )
        for topic_id in PATHS[record_id]
    }

    assert nav_map(result) == expected

    assert set(nav_map(result)).isdisjoint(
        TOPICS - PATHS[record_id]
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "branch,expected_records,expected_nav",
    (
        (
            "ROOT",
            ORDER,
            {1: FULL, 3: FULL, 5: FULL,
             7: FULL, 9: FULL},
        ),
        (
            "ROOT-01",
            (3, 4, 7, 8),
            {1: NAV, 3: FULL, 7: FULL},
        ),
        (
            "ROOT-01-01",
            (7, 8),
            {1: NAV, 3: NAV, 7: FULL},
        ),
        (
            "ROOT-010",
            (9, 10),
            {1: NAV, 9: FULL},
        ),
        (
            "ROOT-02",
            (5, 6),
            {1: NAV, 5: FULL},
        ),
    ),
)
def test_branch_navigation(
    candidate,
    origin,
    branch,
    expected_records,
    expected_nav,
):

    grant(
        candidate,
        origin,
        "branch",
        branch,
        "ALLOW",
    )

    result = execute(candidate)

    assert search_ids(result) == expected_records
    assert nav_map(result) == expected_nav


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "category,expected_records,expected_nav",
    (
        (
            "topic",
            (1, 3, 7, 9, 5),
            {1: FULL, 3: FULL, 5: FULL,
             7: FULL, 9: FULL},
        ),
        (
            "document",
            (2, 4, 10, 6),
            {1: NAV, 3: NAV, 5: NAV, 9: NAV},
        ),
        (
            "image",
            (8,),
            {1: NAV, 3: NAV, 7: NAV},
        ),
        ("catalog", (), {}),
        ("aircraft", (), {}),
        ("component", (), {}),
    ),
)
def test_category_navigation(
    candidate,
    origin,
    category,
    expected_records,
    expected_nav,
):

    grant(
        candidate,
        origin,
        "category",
        category,
        "ALLOW",
    )

    result = execute(candidate)

    assert search_ids(result) == expected_records
    assert nav_map(result) == expected_nav


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize("ancestor_id", (1, 3, 7))
def test_denied_ancestor_is_navigation_only(
    candidate,
    allow_origin,
    deny_origin,
    ancestor_id,
):

    grant(
        candidate,
        allow_origin,
        "record",
        "8",
        "ALLOW",
    )

    grant(
        candidate,
        deny_origin,
        "record",
        str(ancestor_id),
        "DENY",
    )

    result = execute(candidate)

    assert search_ids(result) == (8,)

    assert nav_map(result) == {
        1: NAV,
        3: NAV,
        7: NAV,
    }


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize(
    "branch",
    ("ROOT", "ROOT-01", "ROOT-01-01"),
)
def test_branch_deny_removes_navigation_path(
    candidate,
    allow_origin,
    deny_origin,
    branch,
):

    grant(
        candidate,
        allow_origin,
        "record",
        "8",
        "ALLOW",
    )

    grant(
        candidate,
        deny_origin,
        "branch",
        branch,
        "DENY",
    )

    assert_empty(execute(candidate))


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "field",
    ("title", "platform", "part", "filename"),
)
def test_navigation_metadata_redaction(
    candidate, origin, field
):

    c = candidate[0]

    secret = "PRIVATE-ANCESTOR-METADATA"

    c.execute(
        f"UPDATE main.records SET {field}=? "
        "WHERE id IN (1,3,7)",
        (secret,),
    )

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    result = execute(candidate)

    assert search_ids(result) == (8,)
    assert secret not in repr(result)

    for item in result.navigation:

        assert set(asdict(item)) == {
            "record_id",
            "code",
            "visibility",
        }

    hidden_search = execute(
        candidate,
        query=secret,
    )

    assert hidden_search.search.total == 0
    assert hidden_search.search.items == ()
    assert nav_map(hidden_search) == nav_map(result)


@pytest.mark.parametrize("origin", ORIGINS)
def test_storage_metadata_never_in_navigation(
    candidate, origin
):

    c = candidate[0]

    secret = "private_storage_identifier.pdf"

    c.execute(
        "UPDATE main.records SET stored=? "
        "WHERE id IN (1,3,7,8)",
        (secret,),
    )

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    result = execute(candidate)

    assert search_ids(result) == (8,)
    assert secret not in repr(result)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("offset", (0, 1, 2, 100))
@pytest.mark.parametrize("limit", (1, 2, 100))
def test_navigation_independent_of_pagination(
    candidate, origin, offset, limit
):

    grant(
        candidate,
        origin,
        "branch",
        "ROOT-01",
        "ALLOW",
    )

    result = execute(
        candidate,
        offset=offset,
        limit=limit,
    )

    expected = (3, 4, 7, 8)

    assert result.search.total == 4

    assert search_ids(result) == (
        expected[offset:offset + limit]
    )

    assert nav_map(result) == {
        1: NAV,
        3: FULL,
        7: FULL,
    }


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "query,kind,expected",
    (
        ("Record 8", None, (8,)),
        ("Document", None, ()),
        ("", "topic", ()),
        ("", "image", (8,)),
        ("", "document", ()),
        ("no-match", None, ()),
    ),
)
def test_navigation_independent_of_search_filter(
    candidate, origin, query, kind, expected
):

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    result = execute(
        candidate,
        query=query,
        kind=kind,
    )

    assert search_ids(result) == expected

    assert nav_map(result) == {
        1: NAV,
        3: NAV,
        7: NAV,
    }


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "record_id",
    (2, 4, 6, 8, 10),
)
def test_revocation_removes_unused_ancestors(
    candidate, origin, record_id
):

    permission_id = grant(
        candidate,
        origin,
        "record",
        str(record_id),
        "ALLOW",
    )

    before = execute(candidate)

    assert search_ids(before) == (record_id,)
    assert before.navigation

    revoke(candidate, origin, permission_id)

    assert_empty(execute(candidate))


@pytest.mark.parametrize("origin", ORIGINS)
def test_partial_revocation_preserves_shared_path(
    candidate, origin
):

    first = grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    grant(
        candidate,
        origin,
        "record",
        "4",
        "ALLOW",
    )

    before = execute(candidate)

    assert search_ids(before) == (4, 8)

    assert nav_map(before) == {
        1: NAV,
        3: NAV,
        7: NAV,
    }

    revoke(candidate, origin, first)

    after = execute(candidate)

    assert search_ids(after) == (4,)

    assert nav_map(after) == {
        1: NAV,
        3: NAV,
    }


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "lifecycle",
    ("EXPIRED", "PENDING"),
)
def test_inactive_permission_no_navigation(
    candidate, origin, lifecycle
):

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
        lifecycle,
    )

    assert_empty(execute(candidate))


def test_department_deactivation(candidate):

    c = candidate[0]

    grant(
        candidate,
        PermissionOrigin.DEPARTMENT,
        "record",
        "8",
        "ALLOW",
    )

    assert search_ids(execute(candidate)) == (8,)

    c.execute(
        "UPDATE main.departments "
        "SET is_active=0 WHERE department_id=?",
        (DEPARTMENT,),
    )

    assert_empty(execute(candidate))


def test_department_removal(candidate):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.DEPARTMENT,
        "record",
        "8",
        "ALLOW",
    )

    assert search_ids(execute(candidate)) == (8,)

    c.execute(
        "UPDATE main.users SET department_id=NULL "
        "WHERE user_id=?",
        (limited,),
    )

    assert_empty(execute(candidate))


@pytest.mark.parametrize(
    "role",
    ("admin", "viewer", "limited"),
)
def test_disabled_account(candidate, role):

    c, admin, viewer, limited, now = candidate

    if role == "limited":

        grant(
            candidate,
            PermissionOrigin.INDIVIDUAL,
            "record",
            "8",
            "ALLOW",
        )

    assert execute(candidate, role).navigation

    user_id = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }[role]

    c.execute(
        "UPDATE main.users SET digest='!disabled' "
        "WHERE user_id=?",
        (user_id,),
    )

    assert_empty(execute(candidate, role))


@pytest.mark.parametrize(
    "response",
    (
        None,
        [],
        {},
        "invalid",
        (None,),
        (SimpleNamespace(
            record_id=1,
            code="ROOT",
            visibility="FULL_ACCESS",
        ),),
    ),
)
def test_invalid_navigation_result(
    candidate, monkeypatch, response
):

    monkeypatch.setattr(
        module,
        "build_navigation",
        lambda *args, **kwargs: response,
    )

    c, admin, viewer, limited, now = candidate

    result = module.protected_navigation(
        c, admin, now=now
    )

    assert result == ()


def test_duplicate_navigation_rejected():

    entry = NavigationEntry(
        1,
        "ROOT",
        NavigationVisibility.FULL_ACCESS,
    )

    with pytest.raises(ValueError):

        module.project_navigation(
            (entry, entry)
        )


def test_navigation_exception_redacted(
    candidate, monkeypatch
):

    def fail(*args, **kwargs):

        raise RuntimeError(
            "Private database error"
        )

    monkeypatch.setattr(
        module,
        "build_navigation",
        fail,
    )

    c, admin, viewer, limited, now = candidate

    assert module.protected_navigation(
        c, admin, now=now
    ) == ()


@pytest.mark.parametrize(
    "method",
    (
        "search_session_records",
        "session_navigation",
        "session_search_with_navigation",
    ),
)
@pytest.mark.parametrize("role", ("admin", "viewer", "limited"))
def test_session_wrapper_contract(
    candidate, monkeypatch, method, role
):

    c, admin, viewer, limited, now = candidate

    user_id = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }[role]

    events = []

    def authorized_read(connection, token, operation):

        assert connection is c
        assert token == "synthetic-token"

        events.append("authorized")

        return operation(user_id)

    monkeypatch.setattr(
        module,
        "_authorized_read",
        authorized_read,
    )

    result = getattr(module, method)(
        c, "synthetic-token"
    )

    assert events == ["authorized"]

    if method == "search_session_records":

        assert result.total == (
            0 if role == "limited" else 10
        )

    elif method == "session_navigation":

        assert len(result) == (
            0 if role == "limited" else 5
        )

    else:

        assert result.search.total == (
            0 if role == "limited" else 10
        )

        assert len(result.navigation) == (
            0 if role == "limited" else 5
        )


@pytest.mark.parametrize(
    "method",
    (
        "search_session_records",
        "session_navigation",
        "session_search_with_navigation",
    ),
)
@pytest.mark.parametrize("status", (401, 403))
def test_session_denial_propagation(
    candidate, monkeypatch, method, status
):

    events = []

    def denied(connection, token, operation):

        events.append("denied")

        raise HTTPException(
            status_code=status
        )

    monkeypatch.setattr(
        module,
        "_authorized_read",
        denied,
    )

    with pytest.raises(HTTPException) as error:

        getattr(module, method)(
            candidate[0],
            "invalid-token",
        )

    assert error.value.status_code == status
    assert events == ["denied"]


@pytest.mark.parametrize(
    "kwargs",
    (
        {"query": None},
        {"query": "\x00"},
        {"kind": "unknown"},
        {"offset": -1},
        {"limit": 101},
    ),
)
def test_invalid_combined_request(
    candidate, monkeypatch, kwargs
):

    def unexpected(*args, **kw):

        pytest.fail(
            "Invalid request reached session wrapper"
        )

    monkeypatch.setattr(
        module,
        "_authorized_read",
        unexpected,
    )

    with pytest.raises(SearchValidationError):

        module.session_search_with_navigation(
            candidate[0],
            "synthetic-token",
            **kwargs,
        )


def test_shared_evaluation_timestamp(
    candidate, monkeypatch
):

    events = []

    original_search = module.search_records
    original_navigation = module.build_navigation

    def capture_search(*args, **kwargs):

        events.append(
            ("search", kwargs["now"])
        )

        return original_search(
            *args, **kwargs
        )

    def capture_navigation(*args, **kwargs):

        events.append(
            ("navigation", kwargs["now"])
        )

        return original_navigation(
            *args, **kwargs
        )

    monkeypatch.setattr(
        module,
        "search_records",
        capture_search,
    )

    monkeypatch.setattr(
        module,
        "build_navigation",
        capture_navigation,
    )

    c, admin, viewer, limited, now = candidate

    result = module.search_with_navigation(
        c, admin
    )

    assert result.search.total == 10

    assert len(events) == 2
    assert events[0][0] == "search"
    assert events[1][0] == "navigation"
    assert events[0][1] is events[1][1]
