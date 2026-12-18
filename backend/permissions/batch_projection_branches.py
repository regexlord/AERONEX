
"""Request-local batched branch projection resolution."""

from .batch_authorization_v9 import require_context
from .branch_identity import (
    BranchIdentity,
    validate_branch_code,
)
from .batch_record_identity_v2 import (
    load_record_identity_states,
)

QUERY_BATCH_SIZE = 500
BULK_SCAN_MIN = QUERY_BATCH_SIZE * 8


def load_projection_branches(
    connection,
    projections,
    *,
    _verified_states=None,
    _compact_flat=False,
):

    require_context(connection)

    codes = set()
    topic_count = 0

    for projection in projections.values():

        if projection is None:
            continue

        record_id, kind, code = projection
        if kind == "topic":
            topic_count += 1

        if type(code) is str and "-" not in code:

            if code not in codes:
                validate_branch_code(code)
                codes.add(code)

            continue

        parts = code.split("-")

        for depth in range(1, len(parts) + 1):

            ancestor = "-".join(parts[:depth])
            if ancestor not in codes:
                validate_branch_code(ancestor)
                codes.add(ancestor)

    requested = codes
    resolved = {}
    invalid = set()

    bulk_rows = None

    if (
        _verified_states is not None
        and len(requested) >= BULK_SCAN_MIN
    ):

        count = connection.execute(
            """
            SELECT COUNT(*)
            FROM main.records records
            INDEXED BY idx_records_upper_code_kind
            WHERE records.kind='topic'
            """
        ).fetchone()[0]

        if type(count) is not int or count < 0:

            raise ValueError(
                "Invalid topic count"
            )

        if count == topic_count:
            from backend.database.provider import sqlite3

            if (
                _compact_flat
                and type(_verified_states) is dict
                and type(connection) is sqlite3.Connection
                and (
                    connection.row_factory is sqlite3.Row
                    or connection.row_factory is None
                )
            ):
                from .branch_identity import valid_record_id
                from .batch_record_identity_v2 import validate_record_identity

                compact_cursor = connection.execute(
                    "SELECT records.code, records.id "
                    "FROM main.records records "
                    "INDEXED BY idx_records_upper_code_kind "
                    "WHERE records.kind='topic' "
                    "AND typeof(records.code)='text' "
                    "AND records.code COLLATE BINARY = UPPER(records.code)"
                )

                try:
                    if (
                        type(compact_cursor) is sqlite3.Cursor
                        and getattr(compact_cursor, "row_factory", None)
                        is sqlite3.Row
                    ):
                        compact_cursor.row_factory = None

                    compact = dict(compact_cursor)

                finally:
                    compact_cursor.close()

                if (
                    len(compact) == count
                    and compact.keys() == codes
                    and all(
                        type(code) is str
                        and valid_record_id(record_id)
                        and validate_record_identity(record_id) == record_id
                        and _verified_states.get(record_id) == "ACTIVE"
                        and projections.get(record_id)
                        == (record_id, "topic", code)
                        for code, record_id in compact.items()
                    )
                ):
                    return compact, frozenset()

                # Inconsistent snapshots use the complete
                # historical validation and fail-closed path.

            cursor = connection.execute(
                """
                SELECT UPPER(records.code),
                       records.id,
                       records.code
                FROM main.records records
                INDEXED BY idx_records_upper_code_kind
                WHERE records.kind='topic'
                """
            )

            try:

                if _compact_flat:

                    from .branch_identity import valid_record_id
                    from .batch_record_identity_v2 import validate_record_identity

                    if type(_verified_states) is not dict:
                        raise ValueError("Invalid verified identity states")

                    # Stream branch rows directly into the
                    # request-local compact identity mapping.
                    # Avoid a second large intermediate list.

                    compact = {}

                    for requested_code, record_id, actual_code in cursor:

                        if (
                            type(requested_code) is not str
                            or type(actual_code) is not str
                            or actual_code != requested_code
                            or requested_code not in codes
                            or requested_code in compact
                            or not valid_record_id(record_id)
                        ):
                            raise ValueError("Invalid compact branch projection")

                        validate_record_identity(record_id)

                        if (
                            _verified_states.get(record_id) != "ACTIVE"
                            or projections.get(record_id)
                            != (record_id, "topic", requested_code)
                        ):
                            raise ValueError("Invalid compact branch identity")

                        compact[requested_code] = record_id

                    if (
                        len(compact) != count
                        or compact.keys() != codes
                    ):
                        raise ValueError("Incomplete compact branch resolution")

                    return compact, frozenset()

                scanned = cursor.fetchall()

            finally:
                cursor.close()

            if len(scanned) != count:
                raise ValueError("Incomplete topic projection")

            if all(row[0] in codes for row in scanned):

                bulk_rows = scanned

    if bulk_rows is None:

        requested = tuple(sorted(codes))

        batches = (
            requested[
                offset:offset + QUERY_BATCH_SIZE
            ]
            for offset in range(
                0, len(requested), QUERY_BATCH_SIZE
            )
        )

    else:

        batches = (requested,)

    for batch in batches:

        expected = (
            codes
            if bulk_rows is not None
            else set(batch)
        )

        if bulk_rows is not None:

            rows = bulk_rows

        else:

            placeholders = ",".join(
                "?" for _ in batch
            )

            rows = connection.execute(
                f"""
                SELECT UPPER(records.code),
                       records.id,
                       records.code
                FROM main.records records
                INDEXED BY idx_records_upper_code_kind
                WHERE UPPER(records.code) IN ({placeholders})
                  AND records.kind='topic'
                """,
                batch,
            ).fetchall()

        seen = set()

        for requested_code, record_id, actual_code in rows:

            if (
                type(requested_code) is not str
                or requested_code not in expected
            ):
                raise ValueError(
                    "Unexpected branch projection"
                )

            if requested_code in seen:

                invalid.add(requested_code)
                resolved.pop(requested_code, None)
                continue

            seen.add(requested_code)

            if actual_code != requested_code:

                invalid.add(requested_code)
                continue

            try:

                identity = BranchIdentity(
                    record_id, actual_code
                )

            except Exception:

                invalid.add(requested_code)
                continue

            resolved[requested_code] = identity

        invalid.update(expected - seen)

    for code in invalid:
        resolved.pop(code, None)

    if resolved:

        if _verified_states is None:
            record_ids = tuple(
                identity.record_id for identity in resolved.values()
            )
            states = load_record_identity_states(connection, record_ids)
            if set(states) != set(record_ids):
                raise ValueError("Incomplete branch identity states")
            for code, identity in resolved.items():
                if states[identity.record_id] != "ACTIVE":
                    invalid.add(code)
        else:
            from .batch_record_identity_v2 import validate_record_identity
            if type(_verified_states) is not dict:
                raise ValueError("Invalid verified identity states")

            # Validate every resolved identity, and consume its state
            # in the same pass. Missing identities still use the real
            # identity loader with the exact previous coverage check.
            remaining = []
            pending = []
            for code, identity in resolved.items():
                record_id = identity.record_id
                validate_record_identity(record_id)
                if record_id in _verified_states:
                    if _verified_states[record_id] != "ACTIVE":
                        invalid.add(code)
                else:
                    remaining.append(record_id)
                    pending.append((code, record_id))

            if remaining:
                extra_states = load_record_identity_states(
                    connection, tuple(remaining)
                )
                if set(extra_states) != set(remaining):
                    raise ValueError("Incomplete branch identity states")
                for code, record_id in pending:
                    if extra_states[record_id] != "ACTIVE":
                        invalid.add(code)

        for code in invalid:

            resolved.pop(code, None)

    if set(resolved) | invalid != codes:

        raise ValueError(
            "Incomplete branch resolution"
        )

    if _compact_flat:

        return {
            code: identity.record_id
            for code, identity in resolved.items()
        }, frozenset(invalid)

    return resolved, frozenset(invalid)


def projection_has_valid_branches(
    projection, invalid
):

    if projection is None:
        return False

    parts = projection[2].split("-")

    return not any(
        "-".join(parts[:depth]) in invalid
        for depth in range(1, len(parts) + 1)
    )
