"""Central record authorization policy.

Legacy permission tuples represent explicit grants.
Extended permission effects and lifecycle rules are
introduced in Permission Data Model V2.
"""

from backend.permissions.roles import (
    can_read_all_records,
    requires_record_permission,
)


def matches_branch(code, branch):

    code = str(code or "").upper()
    branch = str(branch or "").upper()

    return bool(branch) and (
        code == branch
        or code.startswith(branch + "-")
    )


def permission_matches(record, scope, target):

    if scope == "category":
        return record["kind"] == target

    if scope == "branch":
        return matches_branch(
            record["code"], target
        )

    if scope == "record":
        return str(record["id"]) == target

    return False


def evaluate_record_access(role, record, permissions):

    if can_read_all_records(role):
        return True

    if not requires_record_permission(role):
        return False

    for permission in permissions:

        if not isinstance(permission, tuple):
            continue

        if len(permission) != 2:
            continue

        scope, target = permission

        if not isinstance(scope, str):
            continue

        if not isinstance(target, str):
            continue

        if permission_matches(
            record, scope, target
        ):
            return True

    return False
