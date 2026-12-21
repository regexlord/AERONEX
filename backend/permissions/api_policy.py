"""Immutable API authorization policy registry.

Candidate infrastructure only.
Role eligibility never replaces resource authorization.
"""
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from backend.permissions.roles import is_admin, is_valid_role
API_POLICY_VERSION = '1.0.0'

class ApiPolicyError(RuntimeError):
    pass

class AccessLevel(str, Enum):
    PUBLIC = 'PUBLIC'
    SESSION_TERMINATION = 'SESSION_TERMINATION'
    AUTHENTICATED = 'AUTHENTICATED'
    ADMIN = 'ADMIN'
    RECORD_PROTECTED = 'RECORD_PROTECTED'

class CredentialMode(str, Enum):
    NONE = 'NONE'
    COOKIE = 'COOKIE'
    BEARER = 'BEARER'

class Operation(str, Enum):
    READ = 'READ'
    WRITE = 'WRITE'
    LOGIN = 'LOGIN'
    LOGOUT = 'LOGOUT'

class ResourceGuard(str, Enum):
    NONE = 'NONE'
    BACKGROUND = 'BACKGROUND'
    SEARCH = 'SEARCH'
    FILE = 'FILE'
    RECORD_WRITE = 'RECORD_WRITE'
    PERMISSION = 'PERMISSION'

@dataclass(frozen=True, slots=True)
class ApiPolicy:
    access: AccessLevel
    credentials: CredentialMode
    operation: Operation
    resource_guard: ResourceGuard = ResourceGuard.NONE

    def __post_init__(self):
        for value, expected in ((self.access, AccessLevel), (self.credentials, CredentialMode), (self.operation, Operation), (self.resource_guard, ResourceGuard)):
            if type(value) is not expected:
                raise ApiPolicyError('Invalid policy type')
        if self.access is AccessLevel.PUBLIC:
            if self.credentials is not CredentialMode.NONE:
                raise ApiPolicyError('Invalid public credentials')
        elif self.credentials is CredentialMode.NONE:
            raise ApiPolicyError('Credentials required')
        if self.access is AccessLevel.RECORD_PROTECTED:
            if self.resource_guard not in (ResourceGuard.SEARCH, ResourceGuard.FILE):
                raise ApiPolicyError('Resource guard required')
        if self.operation is Operation.LOGIN:
            if self.access is not AccessLevel.PUBLIC:
                raise ApiPolicyError('Invalid login policy')
        if self.operation is Operation.LOGOUT:
            if self.access is not AccessLevel.SESSION_TERMINATION:
                raise ApiPolicyError('Invalid logout policy')
        if self.access is AccessLevel.SESSION_TERMINATION:
            if self.operation is not Operation.LOGOUT:
                raise ApiPolicyError('Invalid termination policy')

def _policy(access, operation, guard=ResourceGuard.NONE, credentials=CredentialMode.COOKIE):
    return ApiPolicy(access, credentials, operation, guard)
API_POLICIES = MappingProxyType({('GET', '/'): _policy(AccessLevel.PUBLIC, Operation.READ, credentials=CredentialMode.NONE), ('GET', '/api/background/{slot}'): _policy(AccessLevel.PUBLIC, Operation.READ, ResourceGuard.BACKGROUND, CredentialMode.NONE), ('POST', '/api/login'): _policy(AccessLevel.PUBLIC, Operation.LOGIN, credentials=CredentialMode.NONE), ('POST', '/api/logout'): _policy(AccessLevel.SESSION_TERMINATION, Operation.LOGOUT), ('GET', '/api/me'): _policy(AccessLevel.AUTHENTICATED, Operation.READ), ('GET', '/api/users'): _policy(AccessLevel.ADMIN, Operation.READ), ('POST', '/api/users'): _policy(AccessLevel.ADMIN, Operation.WRITE), ('POST', '/api/users/activate'): _policy(AccessLevel.ADMIN, Operation.WRITE), ('POST', '/api/users/edit'): _policy(AccessLevel.ADMIN, Operation.WRITE), ('POST', '/api/users/deactivate'): _policy(AccessLevel.ADMIN, Operation.WRITE), ('POST', '/api/users/reset-password'): _policy(AccessLevel.ADMIN, Operation.WRITE), ('GET', '/api/audit/stats'): _policy(AccessLevel.ADMIN, Operation.READ), ('GET', '/api/audit/export'): _policy(AccessLevel.ADMIN, Operation.READ), ('GET', '/api/audit/integrity'): _policy(AccessLevel.ADMIN, Operation.READ), ('GET', '/api/audit/logs'): _policy(AccessLevel.ADMIN, Operation.READ), ('GET', '/api/records'): _policy(AccessLevel.RECORD_PROTECTED, Operation.READ, ResourceGuard.SEARCH), ('POST', '/api/records'): _policy(AccessLevel.ADMIN, Operation.WRITE, ResourceGuard.RECORD_WRITE), ('DELETE', '/api/records/{id}'): _policy(AccessLevel.ADMIN, Operation.WRITE, ResourceGuard.RECORD_WRITE), ('POST', '/api/upload'): _policy(AccessLevel.ADMIN, Operation.WRITE, ResourceGuard.RECORD_WRITE), ('GET', '/api/file/{id}'): _policy(AccessLevel.RECORD_PROTECTED, Operation.READ, ResourceGuard.FILE), ('GET', '/api/permissions/{username}'): _policy(AccessLevel.ADMIN, Operation.READ, ResourceGuard.PERMISSION), ('POST', '/api/permissions/grant'): _policy(AccessLevel.ADMIN, Operation.WRITE, ResourceGuard.PERMISSION), ('DELETE', '/api/permissions/{permission_id}'): _policy(AccessLevel.ADMIN, Operation.WRITE, ResourceGuard.PERMISSION), ('GET', '/api/secure-files/{record_id}/preview'): _policy(AccessLevel.RECORD_PROTECTED, Operation.READ, ResourceGuard.FILE, CredentialMode.BEARER), ('GET', '/api/secure-files/{record_id}/download'): _policy(AccessLevel.RECORD_PROTECTED, Operation.READ, ResourceGuard.FILE, CredentialMode.BEARER), ('GET', '/api/desktop-files/{record_id}/preview'): _policy(AccessLevel.RECORD_PROTECTED, Operation.READ, ResourceGuard.FILE, CredentialMode.COOKIE), ('GET', '/api/desktop-files/{record_id}/download'): _policy(AccessLevel.RECORD_PROTECTED, Operation.READ, ResourceGuard.FILE, CredentialMode.COOKIE), ('GET', '/api/s1000d/modules'): _policy(AccessLevel.ADMIN, Operation.READ), ('GET', '/api/s1000d/modules/{module_id}/revisions'): _policy(AccessLevel.ADMIN, Operation.READ), ('GET', '/api/s1000d/revisions/{revision_id}'): _policy(AccessLevel.ADMIN, Operation.READ), ('GET', '/api/s1000d/revisions/{revision_id}/xml'): _policy(AccessLevel.ADMIN, Operation.READ), ('POST', '/api/management/permissions/grant'): _policy(AccessLevel.ADMIN, Operation.WRITE, ResourceGuard.PERMISSION), ('POST', '/api/management/permissions/revoke'): _policy(AccessLevel.ADMIN, Operation.WRITE, ResourceGuard.PERMISSION), ('GET', '/api/management/departments'): _policy(AccessLevel.ADMIN, Operation.READ, ResourceGuard.PERMISSION), ('GET', '/api/management/permissions/history/{username}'): _policy(AccessLevel.ADMIN, Operation.READ, ResourceGuard.PERMISSION), ('POST', '/api/management/departments/create'): _policy(AccessLevel.ADMIN, Operation.WRITE, ResourceGuard.PERMISSION), ('POST', '/api/management/departments/edit'): _policy(AccessLevel.ADMIN, Operation.WRITE, ResourceGuard.PERMISSION), ('POST', '/api/management/departments/membership'): _policy(AccessLevel.ADMIN, Operation.WRITE, ResourceGuard.PERMISSION), ('POST', '/api/management/departments/status'): _policy(AccessLevel.ADMIN, Operation.WRITE, ResourceGuard.PERMISSION)})


# AERONEX operations policy extension
API_POLICIES = MappingProxyType({
    ('GET', '/api/operations/relation_users'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('GET', '/api/operations/relation_departments'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('GET', '/api/operations/relation_configurations'): _policy(AccessLevel.ADMIN, Operation.READ),

    **API_POLICIES,
    ('GET', '/api/operations/component_installations'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('GET', '/api/operations/components'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('GET', '/api/operations/leave_ledger'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('GET', '/api/operations/leave_requests'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('GET', '/api/operations/leave_types'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('GET', '/api/operations/materials'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('GET', '/api/operations/personnel'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('GET', '/api/operations/stock_movements'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('GET', '/api/operations/warehouses'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('POST', '/api/operations/component_installations'): _policy(AccessLevel.ADMIN, Operation.WRITE),
    ('POST', '/api/operations/components'): _policy(AccessLevel.ADMIN, Operation.WRITE),
    ('POST', '/api/operations/leave_ledger'): _policy(AccessLevel.ADMIN, Operation.WRITE),
    ('POST', '/api/operations/leave_requests'): _policy(AccessLevel.ADMIN, Operation.WRITE),
    ('POST', '/api/operations/leave_types'): _policy(AccessLevel.ADMIN, Operation.WRITE),
    ('POST', '/api/operations/materials'): _policy(AccessLevel.ADMIN, Operation.WRITE),
    ('POST', '/api/operations/personnel'): _policy(AccessLevel.ADMIN, Operation.WRITE),
    ('POST', '/api/operations/stock_movements'): _policy(AccessLevel.ADMIN, Operation.WRITE),
    ('POST', '/api/operations/warehouses'): _policy(AccessLevel.ADMIN, Operation.WRITE),
})

def get_api_policy(method, route_template):
    """Accept trusted router templates, not raw request URLs."""
    if type(method) is not str or type(route_template) is not str:
        raise ApiPolicyError('Unknown API policy')
    policy = API_POLICIES.get((method, route_template))
    if policy is None:
        raise ApiPolicyError('Unknown API policy')
    return policy

def role_is_eligible(policy, role):
    """Preliminary role eligibility only; never a final grant."""
    if type(policy) is not ApiPolicy:
        return False
    if policy.access in (AccessLevel.PUBLIC, AccessLevel.SESSION_TERMINATION):
        return False
    if not is_valid_role(role):
        return False
    if policy.access is AccessLevel.ADMIN:
        return is_admin(role)
    return policy.access in (AccessLevel.AUTHENTICATED, AccessLevel.RECORD_PROTECTED)

def requires_resource_guard(policy):
    if type(policy) is not ApiPolicy:
        raise ApiPolicyError('Invalid policy')
    return policy.resource_guard is not ResourceGuard.NONE

def verify_route_inventory(routes, expected_routes):
    """Validate exact route keys and reject duplicates.

    Caller supplies independently collected trusted route keys.
    """
    if type(routes) not in (tuple, list):
        raise ApiPolicyError('Invalid route inventory')
    if type(expected_routes) is not frozenset:
        raise ApiPolicyError('Invalid expected inventory')
    seen = set()
    for entry in routes:
        if type(entry) is not tuple or len(entry) != 2:
            raise ApiPolicyError('Invalid route entry')
        get_api_policy(*entry)
        if entry in seen:
            raise ApiPolicyError('Duplicate route')
        seen.add(entry)
    for entry in expected_routes:
        if type(entry) is not tuple or len(entry) != 2:
            raise ApiPolicyError('Invalid expected route')
        get_api_policy(*entry)
    if seen != expected_routes:
        raise ApiPolicyError('Route inventory mismatch')
    return True

# AERONEX approval policy candidate
API_POLICIES = MappingProxyType({
    **API_POLICIES,
    ('GET', '/api/operations/approval_requests'): _policy(AccessLevel.ADMIN, Operation.READ),
    ('POST', '/api/operations/approval_requests'): _policy(AccessLevel.ADMIN, Operation.WRITE),
    ('POST', '/api/operations/approval_decisions'): _policy(AccessLevel.ADMIN, Operation.WRITE),
    ('POST', '/api/operations/approval_grants'): _policy(AccessLevel.ADMIN, Operation.WRITE),
    ('POST', '/api/operations/approval_grant_revocations'): _policy(AccessLevel.ADMIN, Operation.WRITE),
})

# Explicit maintenance routes, admin only.
API_POLICIES = MappingProxyType({
    **API_POLICIES,
    **{("GET", "/api/operations/"+r): _policy(AccessLevel.ADMIN, Operation.READ)
       for r in ("maintenance_plans", "work_orders", "work_order_documents")},
    **{("POST", "/api/operations/"+r): _policy(AccessLevel.ADMIN, Operation.WRITE)
       for r in ("maintenance_configurations", "maintenance_plans", "work_orders", "work_order_documents", "work_order_completions", "directory_scan")},
})

# Per-user background customization routes.
API_POLICIES = MappingProxyType({
    **API_POLICIES,
    ("POST", "/api/background/{slot}"): ApiPolicy(
        AccessLevel.AUTHENTICATED, CredentialMode.COOKIE,
        Operation.WRITE, ResourceGuard.BACKGROUND
    ),
    ("DELETE", "/api/background/{slot}"): ApiPolicy(
        AccessLevel.AUTHENTICATED, CredentialMode.COOKIE,
        Operation.WRITE, ResourceGuard.BACKGROUND
    ),
})
