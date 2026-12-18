
"""Transaction-local batch branch identity resolution."""

from backend.permissions.branch_identity import (
    BranchIdentity,
    BranchIdentityError,
    validate_branch_code,
)

from backend.permissions.batch_record_identity_v2 import (
    load_record_identity_states,
)

from backend.permissions.rule_loader import (
    require_read_context,
)

BATCH_BRANCH_IDENTITY_VERSION = "1.0.0"

BATCH_SIZE = 500


def load_branch_identity_states(connection, identities):

    require_read_context(connection)

    if type(identities) not in (
        tuple, list, set, frozenset
    ):
        raise BranchIdentityError(
            "Invalid branch identity collection"
        )

    validated = set()

    for identity in identities:

        if type(identity) is not BranchIdentity:
            raise BranchIdentityError(
                "Invalid branch identity"
            )

        validated.add(
            BranchIdentity(
                identity.record_id,
                identity.code,
            )
        )

    if not validated:
        return {}

    record_ids = {
        identity.record_id
        for identity in validated
    }

    record_states = load_record_identity_states(
        connection,
        record_ids,
    )

    if set(record_states) != record_ids:
        raise BranchIdentityError(
            "Incomplete branch registry resolution"
        )

    result = {}
    active = set()

    for identity in validated:

        state = record_states[identity.record_id]

        if state == "RETIRED":

            result[identity] = "RETIRED"

        elif state == "ACTIVE":

            active.add(identity)

        else:

            raise BranchIdentityError(
                "Unregistered branch identity"
            )

    codes = tuple(
        {identity.code for identity in active}
    )

    resolved = {}

    for offset in range(
        0, len(codes), BATCH_SIZE
    ):

        batch = codes[offset:offset + BATCH_SIZE]

        expected = set(batch)

        placeholders = ",".join(
            "?" for _ in batch
        )

        rows = connection.execute(
            f"""
            SELECT UPPER(records.code),
                   records.id,
                   records.code
            FROM main.records records INDEXED BY idx_records_upper_code_kind
            WHERE UPPER(records.code) IN ({placeholders})
              AND records.kind='topic'
            """,
            batch,
        ).fetchall()

        for requested_code, record_id, actual_code in rows:

            if (
                type(requested_code) is not str
                or requested_code not in expected
                or requested_code in resolved
            ):
                raise BranchIdentityError(
                    "Ambiguous branch identity"
                )

            if (
                record_id is None
                or actual_code != requested_code
            ):
                raise BranchIdentityError(
                    "Missing or noncanonical branch"
                )

            validate_branch_code(actual_code)

            resolved[requested_code] = BranchIdentity(
                record_id,
                actual_code,
            )

    if set(resolved) != set(codes):
        raise BranchIdentityError(
            "Incomplete branch resolution"
        )

    for identity in active:

        if resolved.get(identity.code) != identity:
            raise BranchIdentityError(
                "Branch identity mismatch"
            )

        result[identity] = "ACTIVE"

    if set(result) != validated:
        raise BranchIdentityError(
            "Incomplete branch identity state"
        )

    return result
