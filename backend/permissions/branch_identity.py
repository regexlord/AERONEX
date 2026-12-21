'''Candidate branch identity primitives.

Resolves branch codes to registered record identities.
Does not install permission bindings or change authorization.
Caller owns the database transaction.
'''

import re
from dataclasses import dataclass

from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)
from backend.permissions.individual_permission_repository import (
    validate_rule_target,
)
from backend.permissions.record_identity import (
    record_identity_state,
)
from backend.permissions.identity_lifecycle import (
    IdentityLifecycleError,
)
from backend.permissions.rule_loader import (
    require_read_context,
)
from backend.permissions.database_authorization import (
    valid_record_id,
)

BRANCH_IDENTITY_VERSION = "1.0.0"

_BRANCH_TARGET_PATTERN = re.compile(
    r"[A-Z0-9]+(?:-[A-Z0-9]+)*"
)


class BranchIdentityError(IdentityLifecycleError):
    pass


def validate_branch_code(code):
    # Equivalent to PermissionRule construction followed by
    # validate_rule_target for an individual BRANCH rule.
    # No persistent validation cache is used.
    # Canonical ASCII codes satisfy all checks below. Keep the
    # original error classification on every invalid input.
    if (
        type(code) is str
        and len(code) <= 512
        and _BRANCH_TARGET_PATTERN.fullmatch(code) is not None
    ):
        return code

    if (
        type(code) is not str
        or not code
        or code != code.strip()
    ):
        raise ValueError("Invalid permission target")

    if (
        len(code) > 512
        or _BRANCH_TARGET_PATTERN.fullmatch(code) is None
    ):
        raise ValueError("Invalid branch target")

    return code


@dataclass(frozen=True, slots=True)
class BranchIdentity:
    record_id: int
    code: str

    def __post_init__(self):
        if not valid_record_id(self.record_id):
            raise ValueError("Invalid branch record identity")

        validate_branch_code(self.code)


def resolve_branch_identity(connection, code):
    require_read_context(connection)
    validate_branch_code(code)

    rows = connection.execute(
        "SELECT id,code FROM records "
        "WHERE UPPER(code)=? AND kind='topic' "
        "ORDER BY id LIMIT 2",
        (code,),
    ).fetchall()

    if len(rows) != 1:
        raise BranchIdentityError(
            "Missing or ambiguous branch identity"
        )

    row = rows[0]

    if row[1] != code:
        raise BranchIdentityError(
            "Noncanonical branch code"
        )

    identity = BranchIdentity(row[0], row[1])

    if record_identity_state(
        connection, identity.record_id
    ) != "ACTIVE":
        raise BranchIdentityError(
            "Branch identity is not active"
        )

    return identity


def branch_identity_state(connection, identity):
    require_read_context(connection)

    if type(identity) is not BranchIdentity:
        raise ValueError("Invalid branch identity")

    state = record_identity_state(
        connection, identity.record_id
    )

    if state == "UNKNOWN":
        raise BranchIdentityError(
            "Unregistered branch identity"
        )

    if state == "RETIRED":
        return "RETIRED"

    row = connection.execute(
        "SELECT code,kind FROM records WHERE id=?",
        (identity.record_id,),
    ).fetchone()

    if row is None:
        raise BranchIdentityError(
            "Missing active branch record"
        )

    if row[0] != identity.code or row[1] != "topic":
        raise BranchIdentityError(
            "Branch identity attributes changed"
        )

    resolved = resolve_branch_identity(
        connection, identity.code
    )

    if resolved != identity:
        raise BranchIdentityError(
            "Branch identity mismatch"
        )

    return "ACTIVE"
