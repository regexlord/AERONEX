
"""Candidate request-local batch authorization V10.

Preserves V9 permission loading and lifecycle validation.
No persistent cache or production route integration.
"""

from .batch_authorization_v9 import (
    require_context,
    valid_record_id,
    build_permission_index,
    VALID_KINDS,
    CODE_PATTERN,
    MAX_BATCH_SIZE,
)
from .identity_rule_loader_v9 import (
    load_effective_permission_rules_v9,
)
from .branch_identity import resolve_branch_identity
from .model import PermissionScope

BATCH_AUTHORIZATION_VERSION = "10.0.0"
QUERY_BATCH_SIZE = 500


def load_record_projections(connection, record_ids):
    require_context(connection)

    requested = tuple(dict.fromkeys(
        value for value in record_ids
        if valid_record_id(value)
    ))

    result = {}

    for offset in range(0, len(requested), QUERY_BATCH_SIZE):
        batch = requested[offset:offset + QUERY_BATCH_SIZE]
        expected = set(batch)
        placeholders = ",".join("(?)" for _ in batch)

        rows = connection.execute(
            f"""
            WITH requested(record_id) AS (
                VALUES {placeholders}
            )
            SELECT requested.record_id,
                   registry.record_id,
                   records.id,
                   records.kind,
                   records.code
            FROM requested
            LEFT JOIN main.record_identity_registry registry
                ON registry.record_id=requested.record_id
            LEFT JOIN main.records records
                ON records.id=requested.record_id
            """,
            batch,
        ).fetchall()

        if len(rows) != len(batch):
            raise ValueError("Record projection count mismatch")

        for requested_id, registered_id, active_id, kind, code in rows:
            if (
                not valid_record_id(requested_id)
                or requested_id not in expected
                or requested_id in result
            ):
                raise ValueError("Unexpected projection identity")

            if registered_id is not None and (
                type(registered_id) is not int
                or registered_id != requested_id
            ):
                raise ValueError("Corrupt registry identity")

            if active_id is not None and (
                type(active_id) is not int
                or active_id != requested_id
            ):
                raise ValueError("Corrupt record identity")

            if registered_id is None or active_id is None:
                result[requested_id] = None
                continue

            if (
                type(kind) is not str
                or kind not in VALID_KINDS
                or type(code) is not str
                or CODE_PATTERN.fullmatch(code) is None
            ):
                result[requested_id] = None
                continue

            result[requested_id] = (active_id, kind, code)

    if set(result) != set(requested):
        raise ValueError("Incomplete record projection")

    return result


def authorize_projection(
    connection, role, projection, allow, deny, branch_cache
):
    if projection is None:
        return False

    record_id, kind, code = projection
    parts = code.split("-")

    ancestors = tuple(
        "-".join(parts[:depth])
        for depth in range(1, len(parts) + 1)
    )

    for ancestor in ancestors:
        branch = branch_cache.get(ancestor)

        if branch is None:
            branch = resolve_branch_identity(connection, ancestor)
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

    return not bool(keys & deny) and bool(keys & allow)


def authorize_records_v10(
    connection, user_id, record_ids, *, now=None
):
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

        loaded = load_effective_permission_rules_v9(
            connection, user_id, now=now
        )

        if loaded.role not in ("01", "02", "03"):
            return denied

        allow, deny = build_permission_index(loaded)
        projections = load_record_projections(connection, ids)

        branch_cache = {}
        decisions = []

        for record_id in ids:
            if not valid_record_id(record_id):
                decisions.append(False)
                continue

            try:
                result = authorize_projection(
                    connection,
                    loaded.role,
                    projections.get(record_id),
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
