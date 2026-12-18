"""Candidate batch record identity resolution.

All results belong to the caller's current transaction.
No persistent or cross-request cache is used.
"""

from backend.permissions.rule_loader import (
    require_read_context,
)

BATCH_RECORD_IDENTITY_VERSION = "2.0.0"

MAX_RECORD_ID = 9223372036854775807
BATCH_SIZE = 500

# Full-table reads are considered only when they can
# replace a substantial number of parameter batches.
BULK_SCAN_MIN = BATCH_SIZE * 8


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

    if not validated:
        return {}

    ordered = tuple(validated)
    result = {}

    bulk_rows = None

    if len(ordered) >= BULK_SCAN_MIN:

        count = connection.execute(
            "SELECT COUNT(*) FROM main.records"
        ).fetchone()[0]

        if type(count) is not int or count < 0:

            raise BatchRecordIdentityError(
                "Invalid record count"
            )

        if count == len(ordered):

            sql = """
                SELECT records.id,
                       registry.record_id,
                       records.id
                FROM main.records records
                LEFT JOIN main.record_identity_registry registry
                    ON registry.record_id=records.id
                """

            from backend.database.provider import sqlite3

            if (
                type(connection) is sqlite3.Connection
                and (
                    connection.row_factory is sqlite3.Row
                    or connection.row_factory is None
                )
            ):
                identity_cursor = connection.execute(
                    "SELECT records.id "
                    "FROM main.records records "
                    "INNER JOIN main.record_identity_registry registry "
                    "ON registry.record_id=records.id "
                    "WHERE typeof(records.id)='integer' "
                    "AND typeof(registry.record_id)='integer'"
                )

                try:
                    if (
                        type(identity_cursor) is sqlite3.Cursor
                        and getattr(identity_cursor, "row_factory", None)
                        is sqlite3.Row
                    ):
                        identity_cursor.row_factory = None

                    identity_rows = identity_cursor.fetchall()

                finally:
                    identity_cursor.close()

                if len(identity_rows) == count:
                    compact_states = dict.fromkeys(
                        (row[0] for row in identity_rows),
                        "ACTIVE",
                    )

                    if (
                        len(compact_states) == count
                        and compact_states.keys() == validated
                    ):
                        return compact_states

                # Original full-query validation remains
                # mandatory for incomplete or unusual results.

            active = {}
            cursor = connection.execute(sql)

            try:

                for record_id, registered_id, active_id in cursor:

                    if (
                        type(record_id) is not int
                        or type(registered_id) is not int
                        or type(active_id) is not int
                        or registered_id != record_id
                        or active_id != record_id
                        or record_id in active
                    ):
                        break

                    active[record_id] = "ACTIVE"

                else:

                    if len(active) != count:
                        raise BatchRecordIdentityError(
                            "Record identity result count mismatch"
                        )

                    if active.keys() == validated:
                        return active

            finally:
                cursor.close()

            # Retain the original full validation and
            # parameter-batch fallback for uncommon
            # inconsistent or subset snapshots.

            scanned = connection.execute(sql).fetchall()

            if len(scanned) != count:

                raise BatchRecordIdentityError(
                    "Record identity result count mismatch"
                )

            if {row[0] for row in scanned} == validated:

                bulk_rows = scanned

    if bulk_rows is None:

        batches = (
            ordered[offset:offset + BATCH_SIZE]
            for offset in range(
                0, len(ordered), BATCH_SIZE
            )
        )

    else:

        batches = (ordered,)

    for batch in batches:

        expected = validated if bulk_rows is not None else set(batch)

        if bulk_rows is not None:

            rows = bulk_rows

        else:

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
                """,
                batch,
            ).fetchall()

        if len(rows) != len(batch):
            raise BatchRecordIdentityError(
                "Record identity result count mismatch"
            )

        for record_id, registered_id, active_id in rows:

            if (
                type(record_id) is not int
                or record_id not in expected
                or record_id in result
            ):
                raise BatchRecordIdentityError(
                    "Unexpected record identity result"
                )

            if registered_id is not None and (
                type(registered_id) is not int
                or registered_id != record_id
            ):
                raise BatchRecordIdentityError(
                    "Corrupt registry identity"
                )

            if active_id is not None and (
                type(active_id) is not int
                or active_id != record_id
            ):
                raise BatchRecordIdentityError(
                    "Corrupt active record identity"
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

    if result.keys() != validated:
        raise BatchRecordIdentityError(
            "Incomplete record identity resolution"
        )

    return result
