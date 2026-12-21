
"""Adaptive candidate authorization engine.

V9 handles small batches.
V10 handles larger batches.

No persistent cache, legacy permission fallback,
or production integration.
"""

from .batch_authorization_v9 import (
    authorize_records_v9,
    MAX_BATCH_SIZE,
)

from .batch_authorization_v10 import (
    authorize_records_v10,
)

BATCH_AUTHORIZATION_VERSION = "11.0.0"

SMALL_BATCH_THRESHOLD = 10


def authorize_records_v11(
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
        authorize_records_v9
        if len(ids) <= SMALL_BATCH_THRESHOLD
        else authorize_records_v10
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
