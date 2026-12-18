'''Identity-aware database authorization candidate.

Authentication and transaction ownership remain
the responsibility of the trusted caller.

No legacy permission fallback.
No production route integration.
'''

from backend.permissions.database_authorization import (
    valid_record_id,
    VALID_RECORD_KINDS,
)
from backend.permissions.rule_loader import (
    require_read_context,
)
from backend.permissions.identity_rule_loader_v5 import (
    load_effective_permission_rules_v5,
)
from backend.permissions.record_identity import (
    record_identity_state,
)
from backend.permissions.branch_attributes import (
    CODE_PATTERN,
)
from backend.permissions.branch_identity import (
    resolve_branch_identity,
)
from backend.permissions.resolver import (
    evaluate_permission_rules,
)


DATABASE_AUTHORIZATION_VERSION = "5.0.0"


def authorize_record_v5(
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

        loaded = load_effective_permission_rules_v5(
            connection,
            user_id,
            now=now,
        )

        if record_identity_state(
            connection,record_id
        ) != "ACTIVE":
            return False

        row = connection.execute(
            "SELECT id,kind,code FROM records "
            "WHERE id=?",
            (record_id,),
        ).fetchone()

        if row is None:
            return False

        if (
            type(row[0]) is not int
            or row[0] != record_id
            or type(row[1]) is not str
            or row[1] not in VALID_RECORD_KINDS
            or type(row[2]) is not str
            or CODE_PATTERN.fullmatch(row[2]) is None
        ):
            return False

        # Every hierarchy level must have a current,
        # unambiguous and registered topic identity.
        parts = row[2].split("-")

        for depth in range(1,len(parts)+1):
            code = "-".join(parts[:depth])

            identity = resolve_branch_identity(
                connection,code
            )

            if (
                depth == len(parts)
                and row[1] == "topic"
                and identity.record_id != record_id
            ):
                return False

        record = {
            "id":row[0],
            "kind":row[1],
            "code":row[2],
        }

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
        # Corrupt identities, invalid metadata,
        # missing schema and invalid users deny access.
        return False
