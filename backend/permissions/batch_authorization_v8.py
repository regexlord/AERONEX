"""Request-local batch authorization for the V5 candidate schema."""

import re

from .identity_rule_loader_v7 import (
    load_effective_permission_rules_v7,
)

from .branch_identity import resolve_branch_identity
from .record_identity import record_identity_state
from .model import PermissionEffect, PermissionScope

BATCH_AUTHORIZATION_VERSION = "8.0.0"

MAX_BATCH_SIZE = 1000
MAX_RECORD_ID = 9223372036854775807

VALID_KINDS = frozenset({
    "topic",
    "document",
    "catalog",
    "image",
    "aircraft",
    "component",
})

CODE_PATTERN = re.compile(
    r"[A-Z0-9]+(?:-[A-Z0-9]+){0,9}"
)


def valid_record_id(value):

    return (
        type(value) is int
        and 1 <= value <= MAX_RECORD_ID
    )


def require_context(connection):

    if not connection.in_transaction:
        raise ValueError("Active transaction required")

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise ValueError("Foreign keys required")

    if connection.execute(
        "PRAGMA ignore_check_constraints"
    ).fetchone()[0] != 0:
        raise ValueError("CHECK constraints required")

    databases = connection.execute(
        "PRAGMA database_list"
    ).fetchall()

    if any(
        row[1] not in ("main", "temp")
        for row in databases
    ):
        raise ValueError("Attached databases prohibited")

    if connection.execute(
        "SELECT 1 FROM sqlite_temp_master LIMIT 1"
    ).fetchone() is not None:
        raise ValueError("Temporary objects prohibited")


def build_permission_index(loaded):

    allow = set()
    deny = set()

    for rule in (
        loaded.individual_rules
        + loaded.department_rules
    ):

        key = (rule.scope, rule.target)

        if rule.effect is PermissionEffect.ALLOW:
            allow.add(key)

        elif rule.effect is PermissionEffect.DENY:
            deny.add(key)

        else:
            raise ValueError("Invalid permission effect")

    return frozenset(allow), frozenset(deny)


def authorize_loaded_record(
    connection,
    role,
    record_id,
    allow,
    deny,
    branch_cache,
):

    if not valid_record_id(record_id):
        return False

    if record_identity_state(
        connection,
        record_id,
    ) != "ACTIVE":
        return False

    record = connection.execute(
        "SELECT id,kind,code "
        "FROM main.records WHERE id=?",
        (record_id,),
    ).fetchone()

    if record is None:
        return False

    identity, kind, code = record

    if (
        type(identity) is not int
        or identity != record_id
        or type(kind) is not str
        or kind not in VALID_KINDS
        or type(code) is not str
        or CODE_PATTERN.fullmatch(code) is None
    ):
        return False

    parts = code.split("-")

    ancestors = tuple(
        "-".join(parts[:depth])
        for depth in range(1, len(parts) + 1)
    )

    for ancestor in ancestors:

        branch = branch_cache.get(ancestor)

        if branch is None:

            branch = resolve_branch_identity(
                connection,
                ancestor,
            )

            branch_cache[ancestor] = branch

        if (
            kind == "topic"
            and ancestor == code
            and branch.record_id != record_id
        ):
            return False

    if role in ("01", "02"):
        return True

    if role != "03":
        return False

    keys = {
        (PermissionScope.RECORD, str(record_id)),
        (PermissionScope.CATEGORY, kind),
    }

    keys.update(
        (PermissionScope.BRANCH, ancestor)
        for ancestor in ancestors
    )

    return (
        not bool(keys & deny)
        and bool(keys & allow)
    )


def authorize_records_v8(
    connection,
    user_id,
    record_ids,
    *,
    now=None,
):
    """
    Return one boolean per requested record.

    Input must be an exact tuple or list of at most 1000 IDs.
    Invalid collection type or oversized batch raises ValueError.

    The caller owns the transaction. No permission state is
    retained after this function returns.

    The connection must not be concurrently shared or mutated
    by callbacks during this operation.
    """

    if type(record_ids) not in (tuple, list):
        raise ValueError("Expected tuple or list")

    if len(record_ids) > MAX_BATCH_SIZE:
        raise ValueError("Batch size exceeded")

    ids = tuple(record_ids)

    denied = (False,) * len(ids)

    if not ids:
        return ()

    try:
        require_context(connection)

        loaded = load_effective_permission_rules_v7(
            connection,
            user_id,
            now=now,
        )

        if loaded.role not in ("01", "02", "03"):
            return denied

        allow, deny = build_permission_index(loaded)

        # All caches are restricted to this invocation.
        branch_cache = {}
        decisions = []

        for record_id in ids:

            try:
                result = authorize_loaded_record(
                    connection,
                    loaded.role,
                    record_id,
                    allow,
                    deny,
                    branch_cache,
                )

            except Exception:
                result = False

            decisions.append(result is True)

        return tuple(decisions)

    except Exception:
        return denied
