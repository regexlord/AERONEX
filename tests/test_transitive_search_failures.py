"""Fault propagation through the strict atomic search boundary."""

import pytest

from fastapi import HTTPException

from test_batch_authorization_v9 import (
    candidate,
    grant,
)

from test_secure_file_http import http_case

from test_session_file_integration import file_case

from test_session_bound_permissions import session_case

from backend.permissions.model import PermissionOrigin

from backend.documents import atomic_search_navigation as atomic


ROLES = ("admin", "viewer", "limited")

ORIGINS = tuple(PermissionOrigin)


def execute(data, role, **kwargs):

    c, admin, viewer, limited, now = data

    identity = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }[role]

    kwargs.setdefault("now", now)

    return atomic.atomic_search_with_navigation(
        c,
        identity,
        **kwargs,
    )


def fail(*args, **kwargs):

    raise RuntimeError(
        "PRIVATE-INTERNAL-FAILURE"
    )


def assert_redacted(error):

    assert str(error.value) == (
        "Protected search unavailable"
    )

    assert error.value.__suppress_context__ is True


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("query", ("", "ROOT", "missing"))
@pytest.mark.parametrize("limit", (1, 50))
def test_permission_loader_failure(
    candidate, monkeypatch, role, query, limit
):

    monkeypatch.setattr(
        atomic.engine,
        "load_effective_permission_rules_v9",
        fail,
    )

    with pytest.raises(
        atomic.AtomicSearchError
    ) as error:

        execute(
            candidate,
            role,
            query=query,
            limit=limit,
        )

    assert_redacted(error)


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("limit", (1, 50))
def test_permission_index_failure(
    candidate, monkeypatch, role, limit
):

    monkeypatch.setattr(
        atomic.engine,
        "build_permission_index",
        fail,
    )

    with pytest.raises(
        atomic.AtomicSearchError
    ) as error:

        execute(
            candidate,
            role,
            limit=limit,
        )

    assert_redacted(error)


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("position", (1, 5, 10))
def test_strict_dependency_failure(
    candidate, monkeypatch, role, position
):
    from backend.permissions import strict_search_projection as strict

    calls = []
    injected_ids = []

    def injected(connection, record_ids):
        for record_id in record_ids:
            calls.append(record_id)
            if len(calls) == position:
                injected_ids.append(record_id)
                return fail()

        raise AssertionError("Requested identity position unavailable")

    monkeypatch.setattr(
        strict,
        "load_record_identity_states",
        injected,
    )

    with pytest.raises(atomic.AtomicSearchError) as error:
        execute(candidate, role, limit=1)

    assert len(calls) == position
    assert injected_ids == [calls[position - 1]]
    assert_redacted(error)

    print("IDENTITY_FAULT_POSITION:", role, position, "PASS")


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("position", (1, 5, 10))
def test_invalid_identity_state_is_not_denial(
    candidate, monkeypatch, role, position
):
    from backend.permissions import strict_search_projection as strict

    original = strict.load_record_identity_states

    calls = []
    injected_ids = []

    def injected(connection, record_ids):
        record_ids = tuple(record_ids)
        states = dict(original(connection, record_ids))

        for record_id in record_ids:
            calls.append(record_id)

            if len(calls) == position:
                assert states[record_id] == "ACTIVE"
                states[record_id] = "UNKNOWN"
                injected_ids.append(record_id)
                return states

        raise AssertionError("Requested identity position unavailable")

    monkeypatch.setattr(
        strict,
        "load_record_identity_states",
        injected,
    )

    with pytest.raises(atomic.AtomicSearchError) as error:
        execute(candidate, role, limit=1)

    assert len(calls) == position
    assert injected_ids == [calls[position - 1]]
    assert_redacted(error)

    print("INVALID_IDENTITY_POSITION:", role, position, "PASS")


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("position", (2, 5, 10))
def test_late_fault_discards_limited_results(
    candidate, monkeypatch, origin, position
):

    grant(
        candidate,
        origin,
        "branch",
        "ROOT",
        "ALLOW",
    )

    before = execute(
        candidate,
        "limited",
        limit=1,
    )

    assert before.search.total > 1
    assert before.navigation

    original = atomic.authorize_strict_projection

    calls = []

    def injected(*args, **kwargs):

        calls.append(1)

        if len(calls) == position:
            return fail()

        return original(*args, **kwargs)

    monkeypatch.setattr(
        atomic,
        "authorize_strict_projection",
        injected,
    )

    with pytest.raises(
        atomic.AtomicSearchError
    ) as error:

        execute(
            candidate,
            "limited",
            limit=1,
        )

    assert len(calls) == position

    assert_redacted(error)


@pytest.mark.parametrize("role", ROLES)
def test_legacy_batch_function_not_used(
    candidate, monkeypatch, role
):

    before = execute(candidate, role)

    monkeypatch.setattr(
        atomic.engine,
        "authorize_records_v9",
        fail,
    )

    monkeypatch.setattr(
        atomic.engine,
        "authorize_loaded_record",
        fail,
    )

    after = execute(candidate, role)

    assert after == before


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("dependency", (
    "load_effective_permission_rules_v9",
    "build_permission_index",
    "record_identity_state",
))
def test_real_session_dependency_failure(
    http_case, monkeypatch, role, dependency
):
    from backend.permissions import strict_search_projection as strict

    c = http_case["c"]
    token = http_case["tokens"][role]

    calls = []

    def injected(*args, **kwargs):
        calls.append(1)
        return fail()

    if dependency == "record_identity_state":
        owner = strict
        active_dependency = "load_record_identity_states"
    else:
        owner = atomic.engine
        active_dependency = dependency

    monkeypatch.setattr(
        owner,
        active_dependency,
        injected,
    )

    with pytest.raises(HTTPException) as error:
        atomic.atomic_session_search(c, token)

    assert len(calls) == 1
    assert error.value.status_code == 503
    assert error.value.detail == "Protected search unavailable"
    assert not c.in_transaction

    print("SESSION_DEPENDENCY_REACHED:", role, active_dependency)


@pytest.mark.parametrize("role", ROLES)
def test_session_recovers_after_fault(
    http_case, monkeypatch, role
):

    c = http_case["c"]
    token = http_case["tokens"][role]

    before = atomic.atomic_session_search(
        c,
        token,
    )

    with monkeypatch.context() as patch:

        patch.setattr(
            atomic.engine,
            "load_effective_permission_rules_v9",
            fail,
        )

        with pytest.raises(
            HTTPException
        ) as error:

            atomic.atomic_session_search(
                c,
                token,
            )

        assert error.value.status_code == 503
        assert not c.in_transaction

    after = atomic.atomic_session_search(
        c,
        token,
    )

    assert after == before
    assert not c.in_transaction


def test_normal_denial_remains_empty(candidate):

    result = execute(
        candidate,
        "limited",
    )

    assert result.search.total == 0
    assert result.search.items == ()
    assert result.navigation == ()


@pytest.mark.parametrize("role", ("admin", "viewer"))
def test_normal_empty_search_remains_success(
    candidate, role
):

    result = execute(
        candidate,
        role,
        query="NONEXISTENT-SEARCH-TERM",
    )

    assert result.search.total == 0
    assert result.search.items == ()
    assert result.navigation


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("position", (1, 2, 3, 5))
def test_batch_branch_validation_fault(
    candidate, monkeypatch, role, position
):
    from backend.permissions import batch_projection_branches as branches

    original = branches.validate_branch_code
    calls = []

    def injected(code):
        calls.append(code)

        if len(calls) == position:
            return fail()

        return original(code)

    monkeypatch.setattr(
        branches,
        "validate_branch_code",
        injected,
    )

    with pytest.raises(atomic.AtomicSearchError) as error:
        execute(candidate, role, limit=1)

    assert len(calls) == position
    assert_redacted(error)

    print("BRANCH_VALIDATION_FAULT:", role, position, "PASS")


@pytest.mark.parametrize("role", ROLES)
def test_batch_branch_resolution_session_fault(
    http_case, monkeypatch, role
):
    from backend.permissions import strict_search_projection as strict

    c = http_case["c"]
    token = http_case["tokens"][role]
    calls = []

    def injected(*args, **kwargs):
        calls.append(1)
        return fail()

    monkeypatch.setattr(
        strict,
        "load_projection_branches",
        injected,
    )

    with pytest.raises(HTTPException) as error:
        atomic.atomic_session_search(c, token)

    assert len(calls) == 1
    assert error.value.status_code == 503
    assert error.value.detail == "Protected search unavailable"
    assert not c.in_transaction

    print("BRANCH_SESSION_FAULT:", role, "PASS")
