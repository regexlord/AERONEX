"""Candidate database-backed record authorization.

Only for authenticated, server-side user identities.
Requires a caller-owned database transaction.
Never trusts client-provided record attributes or role.
Not connected to production routes.
"""

from backend.permissions.rule_loader import (
    load_effective_permission_rules,
    require_read_context,
)
from backend.permissions.resolver import (
    evaluate_permission_rules,
)

DATABASE_AUTHORIZATION_VERSION = "1.0.0"

VALID_RECORD_KINDS = frozenset({
    "document",
    "catalog",
    "image",
    "aircraft",
    "component",
    "topic",
})

MAX_RECORD_ID = 9223372036854775807


def valid_record_id(value):
    return (
        type(value) is int
        and 0 < value <= MAX_RECORD_ID
    )


def authorize_record(
    connection,
    user_id,
    record_id,
    *,
    now=None,
):
    if not valid_record_id(record_id):
        return False

    try:
        require_read_context(connection)

        loaded = load_effective_permission_rules(
            connection,
            user_id,
            now=now,
        )

        row = connection.execute(
            "SELECT id,kind,code FROM records WHERE id=?",
            (record_id,),
        ).fetchone()

        if row is None:
            return False

        record = {
            "id": row[0],
            "kind": row[1],
            "code": row[2],
        }

        if (
            record["id"] != record_id
            or type(record["kind"]) is not str
            or record["kind"] not in VALID_RECORD_KINDS
            or type(record["code"]) is not str
            or not record["code"]
            or record["code"] != record["code"].strip()
        ):
            return False

        return evaluate_permission_rules(
            loaded.role,
            record,
            loaded.individual_rules,
            loaded.department_rules,
            department_eligible=(
                loaded.department_id is not None
            ),
        ) is True

    except Exception:
        # No permission may be granted after a loading,
        # database or evaluation failure.
        return False
