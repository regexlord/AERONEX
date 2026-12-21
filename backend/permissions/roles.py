"""Central RBAC policy definitions.

This module is independent of database, HTTP and session state.
Unknown roles and capabilities are denied by default.
"""

from enum import Enum
from types import MappingProxyType


RBAC_POLICY_VERSION = "2.0.0"

ROLE_ADMIN = "01"
ROLE_VIEWER = "02"
ROLE_LIMITED = "03"

VALID_ROLES = frozenset({
    ROLE_ADMIN,
    ROLE_VIEWER,
    ROLE_LIMITED,
})


class Capability(str, Enum):

    READ_ALL_RECORDS = "read_all_records"
    READ_GRANTED_RECORDS = "read_granted_records"

    CREATE_RECORD = "create_record"
    UPDATE_RECORD = "update_record"
    DELETE_RECORD = "delete_record"

    MANAGE_USERS = "manage_users"
    MANAGE_PERMISSIONS = "manage_permissions"
    MANAGE_DEPARTMENTS = "manage_departments"

    MANAGE_AUDIT = "manage_audit"
    MANAGE_SYSTEM = "manage_system"


ROLE_NAMES = MappingProxyType({
    ROLE_ADMIN: "Admin",
    ROLE_VIEWER: "Viewer",
    ROLE_LIMITED: "Limited",
})


ROLE_CAPABILITIES = MappingProxyType({

    ROLE_ADMIN: frozenset(Capability),

    ROLE_VIEWER: frozenset({
        Capability.READ_ALL_RECORDS,
        Capability.READ_GRANTED_RECORDS,
    }),

    ROLE_LIMITED: frozenset({
        Capability.READ_GRANTED_RECORDS,
    }),

})


def is_valid_role(role):

    return (
        type(role) is str
        and role in VALID_ROLES
    )


def is_admin(role):

    return (
        is_valid_role(role)
        and role == ROLE_ADMIN
    )


def is_viewer(role):

    return (
        is_valid_role(role)
        and role == ROLE_VIEWER
    )


def is_limited(role):

    return (
        is_valid_role(role)
        and role == ROLE_LIMITED
    )


def has_capability(role, capability):

    if not is_valid_role(role):
        return False

    if not isinstance(capability, Capability):
        return False

    return capability in ROLE_CAPABILITIES[role]


def can_read_all_records(role):

    return has_capability(
        role,
        Capability.READ_ALL_RECORDS,
    )


def requires_record_permission(role):

    return is_limited(role)
