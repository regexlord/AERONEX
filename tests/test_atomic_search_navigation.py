"""Atomic search parity and fault injection."""

import pytest

from fastapi import HTTPException

from test_batch_authorization_v9 import (
    candidate,
    grant,
)

from test_secure_file_http import http_case

from test_session_file_integration import (
    file_case,
    grant as session_grant,
    revoke as session_revoke,
    target_for,
)

from test_session_bound_permissions import session_case

from backend.permissions.model import (
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
)

from backend.documents import (
    atomic_search_navigation as module,
)

from backend.documents.protected_search_navigation import (
    search_with_navigation,
    session_search_with_navigation,
)

ORIGINS = tuple(PermissionOrigin)

ORDER = (
    1, 2, 3, 4, 7, 8, 9, 10, 5, 6
)


def execute(data, role="limited", **kwargs):

    c, admin, viewer, limited, now = data

    user_id = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }[role]

    kwargs.setdefault("now", now)

    return module.atomic_search_with_navigation(
        c,
        user_id,
        **kwargs,
    )


def reference(data, role="limited", **kwargs):

    c, admin, viewer, limited, now = data

    user_id = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }[role]

    kwargs.setdefault("now", now)

    return search_with_navigation(
        c,
        user_id,
        **kwargs,
    )


@pytest.mark.parametrize(
    "role",
    ("admin", "viewer", "limited"),
)
@pytest.mark.parametrize(
    "query",
    ("", "ROOT", "Record 8", "missing"),
)
@pytest.mark.parametrize(
    "kind",
    (None, "topic", "document", "image"),
)
def test_full_role_and_default_deny_parity(
    candidate, role, query, kind
):

    assert execute(
        candidate,
        role,
        query=query,
        kind=kind,
    ) == reference(
        candidate,
        role,
        query=query,
        kind=kind,
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("record_id", range(1, 11))
def test_record_permission_parity(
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

    assert result == reference(candidate)

    assert result.search.total == 1

    assert tuple(
        item.record_id
        for item in result.search.items
    ) == (record_id,)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "branch",
    (
        "ROOT",
        "ROOT-01",
        "ROOT-01-01",
        "ROOT-010",
        "ROOT-02",
    ),
)
@pytest.mark.parametrize(
    "offset,limit",
    ((0, 1), (1, 2), (0, 100), (10, 1)),
)
def test_branch_pagination_parity(
    candidate, origin, branch, offset, limit
):

    grant(
        candidate,
        origin,
        "branch",
        branch,
        "ALLOW",
    )

    assert execute(
        candidate,
        offset=offset,
        limit=limit,
    ) == reference(
        candidate,
        offset=offset,
        limit=limit,
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "kind",
    (
        "topic",
        "document",
        "image",
        "catalog",
        "aircraft",
        "component",
    ),
)
def test_category_permission_parity(
    candidate, origin, kind
):

    grant(
        candidate,
        origin,
        "category",
        kind,
        "ALLOW",
    )

    assert execute(candidate) == reference(candidate)


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize(
    "scope,target",
    (
        ("record", "8"),
        ("record", "1"),
        ("branch", "ROOT-01"),
        ("category", "topic"),
        ("category", "image"),
    ),
)
def test_deny_precedence_parity(
    candidate,
    allow_origin,
    deny_origin,
    scope,
    target,
):

    grant(
        candidate,
        allow_origin,
        "branch",
        "ROOT",
        "ALLOW",
    )

    grant(
        candidate,
        deny_origin,
        scope,
        target,
        "DENY",
    )

    assert execute(candidate) == reference(candidate)


@pytest.mark.parametrize(
    "role",
    ("admin", "viewer", "limited"),
)
def test_rules_loaded_once(
    candidate, monkeypatch, role
):

    original = (
        module.engine.load_effective_permission_rules_v9
    )

    calls = []

    def tracked(*args, **kwargs):

        calls.append(kwargs["now"])

        return original(*args, **kwargs)

    monkeypatch.setattr(
        module.engine,
        "load_effective_permission_rules_v9",
        tracked,
    )

    execute(candidate, role)

    assert len(calls) == 1


@pytest.mark.parametrize(
    "fault_position",
    (1, 2, 5, 10),
)
@pytest.mark.parametrize(
    "role",
    ("admin", "viewer"),
)
def test_authorization_fault_discards_entire_result(
    candidate, monkeypatch, fault_position, role
):

    original = (
        module.authorize_strict_projection
    )

    calls = []

    def injected(*args, **kwargs):

        calls.append(1)

        if len(calls) == fault_position:

            raise RuntimeError(
                "PRIVATE-AUTHORIZATION-ERROR"
            )

        return original(*args, **kwargs)

    monkeypatch.setattr(
        module,
        "authorize_strict_projection",
        injected,
    )

    with pytest.raises(
        module.AtomicSearchError
    ) as error:

        execute(
            candidate,
            role,
            limit=1,
        )

    assert len(calls) == fault_position

    assert str(error.value) == (
        "Protected search unavailable"
    )


@pytest.mark.parametrize(
    "fault_position",
    (1, 2, 5, 10),
)
def test_metadata_fault_discards_entire_result(
    candidate, monkeypatch, fault_position
):

    original = module.project_record

    calls = []

    def injected(row):

        calls.append(row[0])

        if len(calls) == fault_position:

            raise RuntimeError(
                "PRIVATE-METADATA-ERROR"
            )

        return original(row)

    monkeypatch.setattr(
        module,
        "project_record",
        injected,
    )

    with pytest.raises(
        module.AtomicSearchError
    ) as error:

        execute(
            candidate,
            "admin",
            limit=1,
        )

    assert len(calls) == fault_position

    assert "PRIVATE" not in str(error.value)


@pytest.mark.parametrize(
    "fault_position",
    (1, 2, 3, 5),
)
def test_navigation_fault_discards_search(
    candidate, monkeypatch, fault_position
):

    original = module.ProtectedNavigationItem

    calls = []

    def injected(*args, **kwargs):

        calls.append(1)

        if len(calls) == fault_position:

            raise RuntimeError(
                "PRIVATE-NAVIGATION-ERROR"
            )

        return original(*args, **kwargs)

    monkeypatch.setattr(
        module,
        "ProtectedNavigationItem",
        injected,
    )

    with pytest.raises(
        module.AtomicSearchError
    ):

        execute(
            candidate,
            "admin",
            limit=1,
        )

    assert len(calls) == fault_position


@pytest.mark.parametrize(
    "decision",
    (None, 0, 1, "True", (), []),
)
def test_invalid_authorization_decision(
    candidate, monkeypatch, decision
):

    monkeypatch.setattr(
        module,
        "authorize_strict_projection",
        lambda *args, **kwargs: decision,
    )

    with pytest.raises(
        module.AtomicSearchError
    ):

        execute(candidate, "admin")


@pytest.mark.parametrize(
    "field",
    ("title", "platform", "part", "filename", "stored"),
)
@pytest.mark.parametrize("origin", ORIGINS)
def test_hidden_metadata_noninterference(
    candidate, origin, field
):

    c = candidate[0]

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    before = execute(candidate)

    secret = "PRIVATE-HIDDEN-METADATA"

    c.execute(
        f"UPDATE main.records SET {field}=? "
        "WHERE id<>8",
        (secret,),
    )

    after = execute(candidate)

    assert before == after
    assert secret not in repr(after)

    filtered = execute(
        candidate,
        query=secret,
    )

    assert filtered.search.total == 0
    assert filtered.navigation == before.navigation


@pytest.mark.parametrize(
    "role",
    ("admin", "viewer", "limited"),
)
def test_real_session_parity(http_case, role):

    c = http_case["c"]
    token = http_case["tokens"][role]

    expected = session_search_with_navigation(
        c,
        token,
    )

    actual = module.atomic_session_search(
        c,
        token,
    )

    assert actual == expected
    assert not c.in_transaction


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "scope",
    tuple(PermissionScope),
)
def test_real_session_revocation(
    http_case, origin, scope
):

    case = http_case
    c = case["c"]
    token = case["tokens"]["limited"]

    permission_id = session_grant(
        case,
        origin,
        scope,
        target_for(case, scope),
        PermissionEffect.ALLOW,
    )

    before = module.atomic_session_search(
        c,
        token,
    )

    assert before.search.total > 0
    assert before.navigation

    session_revoke(
        case,
        origin,
        permission_id,
    )

    after = module.atomic_session_search(
        c,
        token,
    )

    assert after.search.total == 0
    assert after.search.items == ()
    assert after.navigation == ()
    assert not c.in_transaction


@pytest.mark.parametrize(
    "fault_target",
    (
        "project_record",
        "ProtectedNavigationItem",
    ),
)
def test_real_session_fault_redaction(
    http_case, monkeypatch, fault_target
):

    c = http_case["c"]
    token = http_case["tokens"]["admin"]

    def injected(*args, **kwargs):

        raise RuntimeError(
            "PRIVATE-INTERNAL-DETAIL"
        )

    monkeypatch.setattr(
        module,
        fault_target,
        injected,
    )

    with pytest.raises(HTTPException) as error:

        module.atomic_session_search(
            c,
            token,
        )

    assert error.value.status_code == 503

    assert error.value.detail == (
        "Protected search unavailable"
    )

    assert not c.in_transaction


@pytest.mark.parametrize(
    "token",
    (None, "", "invalid-token"),
)
def test_invalid_session_rejected(http_case, token):

    c = http_case["c"]

    with pytest.raises(HTTPException) as error:

        module.atomic_session_search(
            c,
            token,
        )

    assert error.value.status_code in (401, 403)

    assert not c.in_transaction
