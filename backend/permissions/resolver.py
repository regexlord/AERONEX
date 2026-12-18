"""Candidate V2 record permission resolver.

Pure evaluation only. Identity, department membership,
expiration and database target validation belong to callers.
Not connected to production authorization.
"""

from backend.permissions.model import (
    PermissionRule,
    PermissionOrigin,
    PermissionEffect,
    resolve_matching_rules,
)
from backend.permissions.engine import permission_matches
from backend.permissions.roles import (
    can_read_all_records,
    requires_record_permission,
)

RESOLVER_VERSION = "2.0.0"


def evaluate_permission_rules(
    role,
    record,
    individual_rules=(),
    department_rules=(),
    *,
    department_eligible=False,
):
    if can_read_all_records(role):
        return True

    if not requires_record_permission(role):
        return False

    if type(department_eligible) is not bool:
        return False

    try:
        individual = tuple(individual_rules)
        department = tuple(department_rules)

        for rule in individual:
            if (
                type(rule) is not PermissionRule
                or rule.origin is not PermissionOrigin.INDIVIDUAL
            ):
                return False

        for rule in department:
            if (
                type(rule) is not PermissionRule
                or rule.origin is not PermissionOrigin.DEPARTMENT
            ):
                return False

        rules = individual + (
            department if department_eligible else ()
        )

        matched = [
            rule for rule in rules
            if permission_matches(
                record, rule.scope.value, rule.target
            )
        ]

        return (
            resolve_matching_rules(matched)
            is PermissionEffect.ALLOW
        )

    except (TypeError, ValueError, KeyError, IndexError):
        return False
