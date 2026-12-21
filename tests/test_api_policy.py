from dataclasses import FrozenInstanceError

import pytest

from backend.permissions.api_policy import (
    API_POLICIES,
    ApiPolicy,
    ApiPolicyError,
    AccessLevel,
    CredentialMode,
    Operation,
    ResourceGuard,
    get_api_policy,
    role_is_eligible,
    requires_resource_guard,
    verify_route_inventory,
)


EXPECTED = (
    ("GET", "/", "PUBLIC"),
    ("GET", "/api/background/{slot}", "PUBLIC"),
    ("POST", "/api/login", "PUBLIC"),
    ("POST", "/api/logout", "SESSION_TERMINATION"),
    ("GET", "/api/me", "AUTHENTICATED"),
    ("GET", "/api/users", "ADMIN"),
    ("POST", "/api/users", "ADMIN"),
    ("POST", "/api/users/activate", "ADMIN"),
    ("POST", "/api/users/edit", "ADMIN"),
    ("POST", "/api/users/deactivate", "ADMIN"),
    ("POST", "/api/users/reset-password", "ADMIN"),
    ("GET", "/api/audit/stats", "ADMIN"),
    ("GET", "/api/audit/logs", "ADMIN"),
    ("GET", "/api/audit/integrity", "ADMIN"),
    ("GET", "/api/audit/export", "ADMIN"),
    ("GET", "/api/records", "RECORD_PROTECTED"),
    ("POST", "/api/records", "ADMIN"),
    ("DELETE", "/api/records/{id}", "ADMIN"),
    ("POST", "/api/upload", "ADMIN"),
    ("GET", "/api/file/{id}", "RECORD_PROTECTED"),
    ("GET", "/api/permissions/{username}", "ADMIN"),
    ("POST", "/api/permissions/grant", "ADMIN"),
    ("DELETE", "/api/permissions/{permission_id}", "ADMIN"),
    ("GET", "/api/secure-files/{record_id}/preview",
     "RECORD_PROTECTED"),
    ("GET", "/api/secure-files/{record_id}/download",
     "RECORD_PROTECTED"),
    ('GET', '/api/s1000d/modules', 'ADMIN'),
    ('GET', '/api/s1000d/modules/{module_id}/revisions', 'ADMIN'),
    ('GET', '/api/s1000d/revisions/{revision_id}', 'ADMIN'),
    ('GET', '/api/s1000d/revisions/{revision_id}/xml', 'ADMIN'),
    ('GET', '/api/desktop-files/{record_id}/preview', 'RECORD_PROTECTED'),
    ('GET', '/api/desktop-files/{record_id}/download', 'RECORD_PROTECTED'),
    ('POST', '/api/management/permissions/grant', 'ADMIN'),
    ('POST', '/api/management/permissions/revoke', 'ADMIN'),
    ('GET', '/api/management/departments', 'ADMIN'),
    ('GET', '/api/management/permissions/history/{username}', 'ADMIN'),
    ('POST', '/api/management/departments/create', 'ADMIN'),
    ('POST', '/api/management/departments/edit', 'ADMIN'),
    ('POST', '/api/management/departments/membership', 'ADMIN'),
    ('POST', '/api/management/departments/status', 'ADMIN'),
)


OPERATIONS_EXPECTED = (
    ('GET', '/api/operations/relation_users', 'ADMIN'),
    ('GET', '/api/operations/relation_departments', 'ADMIN'),
    ('GET', '/api/operations/relation_configurations', 'ADMIN'),
    ('GET', '/api/operations/component_installations', 'ADMIN'),
    ('GET', '/api/operations/components', 'ADMIN'),
    ('GET', '/api/operations/leave_ledger', 'ADMIN'),
    ('GET', '/api/operations/leave_requests', 'ADMIN'),
    ('GET', '/api/operations/leave_types', 'ADMIN'),
    ('GET', '/api/operations/materials', 'ADMIN'),
    ('GET', '/api/operations/personnel', 'ADMIN'),
    ('GET', '/api/operations/stock_movements', 'ADMIN'),
    ('GET', '/api/operations/warehouses', 'ADMIN'),
    ('GET', '/api/operations/approval_requests', 'ADMIN'),
    ('POST', '/api/operations/component_installations', 'ADMIN'),
    ('POST', '/api/operations/components', 'ADMIN'),
    ('POST', '/api/operations/leave_ledger', 'ADMIN'),
    ('POST', '/api/operations/leave_requests', 'ADMIN'),
    ('POST', '/api/operations/leave_types', 'ADMIN'),
    ('POST', '/api/operations/materials', 'ADMIN'),
    ('POST', '/api/operations/personnel', 'ADMIN'),
    ('POST', '/api/operations/stock_movements', 'ADMIN'),
    ('POST', '/api/operations/warehouses', 'ADMIN'),
    ('POST', '/api/operations/approval_requests', 'ADMIN'),
    ('POST', '/api/operations/approval_decisions', 'ADMIN'),
    ('POST', '/api/operations/approval_grants', 'ADMIN'),
    ('POST', '/api/operations/approval_grant_revocations', 'ADMIN'),
)

EXPECTED = EXPECTED + OPERATIONS_EXPECTED + (
    ("POST", "/api/background/{slot}", "AUTHENTICATED"),
    ("DELETE", "/api/background/{slot}", "AUTHENTICATED"),
    ("GET", "/api/operations/maintenance_plans", "ADMIN"),
    ("GET", "/api/operations/work_orders", "ADMIN"),
    ("GET", "/api/operations/work_order_documents", "ADMIN"),
    ("POST", "/api/operations/maintenance_configurations", "ADMIN"),
    ("POST", "/api/operations/maintenance_plans", "ADMIN"),
    ("POST", "/api/operations/work_orders", "ADMIN"),
    ("POST", "/api/operations/work_order_documents", "ADMIN"),
    ("POST", "/api/operations/work_order_completions", "ADMIN"),
    ("POST", "/api/operations/directory_scan", "ADMIN"),
)

KEYS = tuple((m, p) for m, p, _ in EXPECTED)


def test_exact_registry():
    assert len(API_POLICIES) == 76
    assert set(API_POLICIES) == set(KEYS)


@pytest.mark.parametrize("method,path,access", EXPECTED)
def test_policy_classification(method, path, access):
    assert get_api_policy(method, path).access.value == access


@pytest.mark.parametrize("method,path,access", EXPECTED)
@pytest.mark.parametrize("role", [
    "01", "02", "03", None, "", "04",
    1, True, "admin", " 01", "01 ",
])
def test_role_matrix(method, path, access, role):

    expected = (
        role == "01"
        if access == "ADMIN"
        else (
            role in ("01", "02", "03")
            if access in (
                "AUTHENTICATED", "RECORD_PROTECTED"
            )
            else False
        )
    )

    assert role_is_eligible(
        get_api_policy(method, path), role
    ) is expected


@pytest.mark.parametrize("method,path", KEYS)
def test_credential_policy(method, path):
    policy = get_api_policy(method, path)

    if path in ("/", "/api/login") or (
        method == "GET" and path == "/api/background/{slot}"
    ):
        expected = CredentialMode.NONE
    elif path.startswith("/api/secure-files/"):
        expected = CredentialMode.BEARER
    else:
        expected = CredentialMode.COOKIE

    assert policy.credentials is expected


@pytest.mark.parametrize("method,path", [
    ("GET", "/api/unknown"),
    ("POST", "/api/me"),
    ("GET", "/api/file/1"),
    ("get", "/api/users"),
    ("GET", "/api/users/"),
    ("GET", "/API/users"),
    ("GET", "/api/users?admin=true"),
    ("HEAD", "/api/users"),
    ("OPTIONS", "/api/users"),
    ("GET", "/api/%75sers"),
    ("GET", "/api//users"),
    (None, "/api/users"),
    (True, "/api/users"),
    ("GET", None),
    ("GET", []),
    ("GET", "/openapi.json"),
    ("GET", "/docs"),
    ("GET", "/redoc"),
])
def test_unknown_policy_denied(method, path):
    with pytest.raises(ApiPolicyError):
        get_api_policy(method, path)


@pytest.mark.parametrize("method,path,guard", [
    ("GET", "/", ResourceGuard.NONE),
    ("GET", "/api/background/{slot}", ResourceGuard.BACKGROUND),
    ("POST", "/api/background/{slot}", ResourceGuard.BACKGROUND),
    ("DELETE", "/api/background/{slot}", ResourceGuard.BACKGROUND),
    ("GET", "/api/records", ResourceGuard.SEARCH),
    ("GET", "/api/file/{id}", ResourceGuard.FILE),
    ("GET", "/api/secure-files/{record_id}/preview",
     ResourceGuard.FILE),
    ("GET", "/api/secure-files/{record_id}/download",
     ResourceGuard.FILE),
    ("POST", "/api/records", ResourceGuard.RECORD_WRITE),
    ("POST", "/api/upload", ResourceGuard.RECORD_WRITE),
    ("DELETE", "/api/records/{id}", ResourceGuard.RECORD_WRITE),
    ("GET", "/api/permissions/{username}", ResourceGuard.PERMISSION),
    ("POST", "/api/permissions/grant", ResourceGuard.PERMISSION),
    ("DELETE", "/api/permissions/{permission_id}",
     ResourceGuard.PERMISSION),
    ('GET', '/api/desktop-files/{record_id}/preview', ResourceGuard.FILE),
    ('GET', '/api/desktop-files/{record_id}/download', ResourceGuard.FILE),
    ('POST', '/api/management/permissions/grant', ResourceGuard.PERMISSION),
    ('POST', '/api/management/permissions/revoke', ResourceGuard.PERMISSION),
    ('GET', '/api/management/departments', ResourceGuard.PERMISSION),
    ('GET', '/api/management/permissions/history/{username}', ResourceGuard.PERMISSION),
    ('POST', '/api/management/departments/create', ResourceGuard.PERMISSION),
    ('POST', '/api/management/departments/edit', ResourceGuard.PERMISSION),
    ('POST', '/api/management/departments/membership', ResourceGuard.PERMISSION),
    ('POST', '/api/management/departments/status', ResourceGuard.PERMISSION),
])
def test_resource_guard(method, path, guard):
    policy = get_api_policy(method, path)
    assert policy.resource_guard is guard
    assert requires_resource_guard(policy) is (
        guard is not ResourceGuard.NONE
    )


def test_registry_immutable():
    with pytest.raises(TypeError):
        API_POLICIES[("GET", "/unknown")] = None


@pytest.mark.parametrize("method,path", KEYS)
def test_policy_immutable(method, path):
    policy = get_api_policy(method, path)
    with pytest.raises(FrozenInstanceError):
        policy.access = AccessLevel.PUBLIC


@pytest.mark.parametrize("value", [
    None, True, {}, [], "ADMIN", 1,
])
def test_invalid_policy(value):
    assert role_is_eligible(value, "01") is False
    with pytest.raises(ApiPolicyError):
        requires_resource_guard(value)


@pytest.mark.parametrize("args", [
    ("PUBLIC", CredentialMode.NONE, Operation.READ),
    (AccessLevel.PUBLIC, "NONE", Operation.READ),
    (AccessLevel.PUBLIC, CredentialMode.NONE, "READ"),
    (AccessLevel.PUBLIC, CredentialMode.COOKIE, Operation.READ),
    (AccessLevel.ADMIN, CredentialMode.NONE, Operation.READ),
    (AccessLevel.RECORD_PROTECTED, CredentialMode.COOKIE,
     Operation.READ),
    (AccessLevel.ADMIN, CredentialMode.COOKIE, Operation.LOGIN),
    (AccessLevel.AUTHENTICATED, CredentialMode.COOKIE,
     Operation.LOGOUT),
    (AccessLevel.SESSION_TERMINATION, CredentialMode.COOKIE,
     Operation.READ),
])
def test_invalid_policy_construction(args):
    with pytest.raises(ApiPolicyError):
        ApiPolicy(*args)


def test_complete_candidate_inventory():
    assert verify_route_inventory(KEYS, frozenset(KEYS))


def test_legacy_inventory():
    legacy = tuple(
        key for key in KEYS
        if not key[1].startswith((
            "/api/secure-files/",
            "/api/desktop-files/",
            "/api/management/",
            "/api/operations/"
        ))
    )
    assert len(legacy) == 29
    assert verify_route_inventory(legacy, frozenset(legacy))


@pytest.mark.parametrize("missing", KEYS)
def test_missing_route(missing):
    routes = tuple(key for key in KEYS if key != missing)
    with pytest.raises(ApiPolicyError):
        verify_route_inventory(routes, frozenset(KEYS))


@pytest.mark.parametrize("duplicate", KEYS)
def test_duplicate_route(duplicate):
    with pytest.raises(ApiPolicyError):
        verify_route_inventory(
            KEYS + (duplicate,), frozenset(KEYS)
        )


@pytest.mark.parametrize("extra", [
    ("GET", "/api/unknown"),
    ("GET", "/docs"),
    ("GET", "/openapi.json"),
    ("POST", "/api/audit/logs"),
    ("GET", "/api/file/123"),
    ("GET",),
    "GET",
    None,
])
def test_unregistered_route(extra):
    with pytest.raises(ApiPolicyError):
        verify_route_inventory(
            KEYS + (extra,), frozenset(KEYS)
        )


# AERONEX 11.6 - Active/candidate inventory separation.

SECURE_FILE_ROUTE_KEYS = frozenset({
    ("GET", "/api/secure-files/{record_id}/preview"),
    ("GET", "/api/secure-files/{record_id}/download"),
})

CANDIDATE_ROUTE_KEYS = frozenset()

ACTIVE_ROUTE_KEYS = frozenset(KEYS) - CANDIDATE_ROUTE_KEYS


def test_active_candidate_policy_partition():
    assert len(ACTIVE_ROUTE_KEYS) == 76
    assert len(CANDIDATE_ROUTE_KEYS) == 0
    assert len(SECURE_FILE_ROUTE_KEYS) == 2
    assert SECURE_FILE_ROUTE_KEYS <= ACTIVE_ROUTE_KEYS

    assert ACTIVE_ROUTE_KEYS.isdisjoint(
        CANDIDATE_ROUTE_KEYS
    )

    assert (
        ACTIVE_ROUTE_KEYS | CANDIDATE_ROUTE_KEYS
    ) == frozenset(API_POLICIES)


def test_actual_application_route_inventory():
    from main import app

    from backend.permissions.effective_route_binding import (
        iter_effective_routes,
    )

    actual = tuple(
        (method, path)
        for _, path, methods in iter_effective_routes(app)
        for method in methods
    )

    assert len(actual) == 76
    assert len(actual) == len(set(actual))
    assert SECURE_FILE_ROUTE_KEYS <= frozenset(actual)
    assert frozenset(actual) == ACTIVE_ROUTE_KEYS

    assert verify_route_inventory(
        actual,
        ACTIVE_ROUTE_KEYS,
    )

    assert CANDIDATE_ROUTE_KEYS.isdisjoint(actual)


@pytest.mark.parametrize("method,path", [
    ("GET", "/api/s1000d/modules"),
    ("GET", "/api/s1000d/modules/{module_id}/revisions"),
    ("GET", "/api/s1000d/revisions/{revision_id}"),
    ("GET", "/api/s1000d/revisions/{revision_id}/xml"),
])
def test_s1000d_policy_contract(method, path):
    policy = get_api_policy(method, path)

    assert policy.access is AccessLevel.ADMIN
    assert policy.credentials is CredentialMode.COOKIE
    assert policy.operation is Operation.READ

    assert role_is_eligible(policy, "01")
    assert not role_is_eligible(policy, "02")
    assert not role_is_eligible(policy, "03")
    assert not role_is_eligible(policy, None)


@pytest.mark.parametrize("method,path", [
    ("GET", "/api/desktop-files/{record_id}/preview"),
    ("GET", "/api/desktop-files/{record_id}/download"),
])
def test_desktop_file_policy_contract(method, path):
    policy = get_api_policy(method, path)

    assert policy.access is AccessLevel.RECORD_PROTECTED
    assert policy.credentials is CredentialMode.COOKIE
    assert policy.operation is Operation.READ
    assert policy.resource_guard is ResourceGuard.FILE

    assert role_is_eligible(policy, "01")
    assert role_is_eligible(policy, "02")
    assert role_is_eligible(policy, "03")
    assert not role_is_eligible(policy, None)


@pytest.mark.parametrize("method,path,operation", [
    ("POST", "/api/management/permissions/grant", Operation.WRITE),
    ("POST", "/api/management/permissions/revoke", Operation.WRITE),
    ("GET", "/api/management/departments", Operation.READ),
    ("GET", "/api/management/permissions/history/{username}", Operation.READ),
    ("POST", "/api/management/departments/create", Operation.WRITE),
    ("POST", "/api/management/departments/edit", Operation.WRITE),
    ("POST", "/api/management/departments/membership", Operation.WRITE),
    ("POST", "/api/management/departments/status", Operation.WRITE),
])
def test_management_policy_contract(method, path, operation):
    policy = get_api_policy(method, path)

    assert policy.access is AccessLevel.ADMIN
    assert policy.credentials is CredentialMode.COOKIE
    assert policy.operation is operation
    assert policy.resource_guard is ResourceGuard.PERMISSION

    assert role_is_eligible(policy, "01")
    assert not role_is_eligible(policy, "02")
    assert not role_is_eligible(policy, "03")
    assert not role_is_eligible(policy, None)


@pytest.mark.parametrize(
    "method,path,access", OPERATIONS_EXPECTED
)
def test_operations_policy_contract(method, path, access):

    policy = get_api_policy(method, path)

    assert policy.access is AccessLevel.ADMIN
    assert policy.credentials is CredentialMode.COOKIE

    assert policy.operation is (
        Operation.READ
        if method == "GET"
        else Operation.WRITE
    )

    assert policy.resource_guard is ResourceGuard.NONE

    assert role_is_eligible(policy, "01")
    assert not role_is_eligible(policy, "02")
    assert not role_is_eligible(policy, "03")
    assert not role_is_eligible(policy, None)
