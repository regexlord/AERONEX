"""Adaptive candidate engine with V11 rule loading."""

from .batch_authorization_v9 import (
    require_context,
    valid_record_id,
    build_permission_index,
    authorize_loaded_record,
    MAX_BATCH_SIZE,
)

from .batch_authorization_v10 import (
    load_record_projections,
    authorize_projection,
)

from .identity_rule_loader_v11 import (
    load_effective_permission_rules_v11,
)

from .batch_projection_branches import (
    load_projection_branches,
    projection_has_valid_branches,
)

BATCH_AUTHORIZATION_VERSION = "12.1.0"
SMALL_BATCH_THRESHOLD = 10


def authorize_small_batch_v12(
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

        loaded = load_effective_permission_rules_v11(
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

def authorize_large_batch_v12(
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

        loaded = load_effective_permission_rules_v11(
            connection, user_id, now=now
        )

        if loaded.role not in ("01", "02", "03"):
            return denied

        allow, deny = build_permission_index(loaded)
        projections = load_record_projections(connection, ids)

        branch_cache, invalid_branches = load_projection_branches(
            connection, projections
        )
        decisions = []

        for record_id in ids:
            if not valid_record_id(record_id):
                decisions.append(False)
                continue

            if not projection_has_valid_branches(
                projections.get(record_id), invalid_branches
            ):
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

def authorize_records_v12(
    connection,
    user_id,
    record_ids,
    *,
    now=None,
):

    if type(record_ids) not in (tuple, list):
        raise ValueError("Expected tuple or list")

    if len(record_ids) > MAX_BATCH_SIZE:
        raise ValueError("Batch size exceeded")

    ids = tuple(record_ids)

    if not ids:
        return ()

    denied = (False,) * len(ids)

    engine = (
        authorize_small_batch_v12
        if len(ids) <= SMALL_BATCH_THRESHOLD
        else authorize_large_batch_v12
    )

    try:

        result = engine(
            connection,
            user_id,
            ids,
            now=now,
        )

        if (
            type(result) is not tuple
            or len(result) != len(ids)
            or any(type(value) is not bool for value in result)
        ):
            return denied

        return result

    except Exception:
        return denied
