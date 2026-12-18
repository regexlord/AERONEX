"""Candidate batch record identity resolution.

All results belong to the caller's current transaction.
No persistent or cross-request cache is used.
"""

from backend.permissions.rule_loader import (
    require_read_context,
)

BATCH_RECORD_IDENTITY_VERSION = "1.0.0"

MAX_RECORD_ID = 9223372036854775807
BATCH_SIZE = 500


class BatchRecordIdentityError(RuntimeError):
    pass


def validate_record_identity(record_id):

    if (
        type(record_id) is not int
        or record_id < 1
        or record_id > MAX_RECORD_ID
    ):
        raise BatchRecordIdentityError(
            "Invalid record identity"
        )

    return record_id


def load_record_identity_states(connection, record_ids):

    require_read_context(connection)

    if type(record_ids) not in (
        list, tuple, set, frozenset
    ):
        raise BatchRecordIdentityError(
            "Invalid record identity collection"
        )

    validated = set()

    for record_id in record_ids:

        validated.add(
            validate_record_identity(record_id)
        )

    ordered = sorted(validated)

    if not ordered:
        return {}

    result = {}

    for offset in range(
        0, len(ordered), BATCH_SIZE
    ):

        batch = ordered[
            offset:offset + BATCH_SIZE
        ]

        placeholders = ",".join(
            "(?)" for _ in batch
        )

        rows = connection.execute(
            f"""
            WITH requested(record_id) AS (
                VALUES {placeholders}
            )
            SELECT requested.record_id,
                   registry.record_id,
                   records.id
            FROM requested
            LEFT JOIN main.record_identity_registry registry
                ON registry.record_id=requested.record_id
            LEFT JOIN main.records records
                ON records.id=requested.record_id
            ORDER BY requested.record_id
            """,
            tuple(batch),
        ).fetchall()

        if len(rows) != len(batch):
            raise BatchRecordIdentityError(
                "Record identity result count mismatch"
            )

        for expected_id, row in zip(batch, rows):

            record_id, registered_id, active_id = row

            if (
                type(record_id) is not int
                or record_id != expected_id
                or record_id in result
            ):
                raise BatchRecordIdentityError(
                    "Unexpected record identity result"
                )

            for value in (
                registered_id, active_id
            ):

                if value is not None and (
                    type(value) is not int
                    or value != record_id
                ):
                    raise BatchRecordIdentityError(
                        "Corrupt record identity reference"
                    )

            if active_id is not None:

                if registered_id is None:
                    raise BatchRecordIdentityError(
                        "Active record missing registry identity"
                    )

                state = "ACTIVE"

            elif registered_id is not None:

                state = "RETIRED"

            else:

                state = "UNKNOWN"

            result[record_id] = state

    if set(result) != validated:
        raise BatchRecordIdentityError(
            "Incomplete record identity resolution"
        )

    return result
