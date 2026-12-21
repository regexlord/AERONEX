'''Lifecycle-aware candidate record authorization.

Requires an authenticated server-side user identity and a
caller-owned database transaction.

Not connected to production routes.
Never falls back to legacy permission tables.
'''

from backend.permissions.database_authorization import (
    valid_record_id,
    VALID_RECORD_KINDS,
)
from backend.permissions.active_rule_loader import (
    load_effective_permission_rules_v2,
)
from backend.permissions.rule_loader import (
    require_read_context,
)
from backend.permissions.resolver import (
    evaluate_permission_rules,
)

DATABASE_AUTHORIZATION_V2_VERSION = "2.0.0"


def authorize_record_v2(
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

        loaded = load_effective_permission_rules_v2(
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

        if (
            type(row[0]) is not int
            or row[0]!=record_id
            or type(row[1]) is not str
            or row[1] not in VALID_RECORD_KINDS
            or type(row[2]) is not str
            or not row[2]
            or row[2]!=row[2].strip()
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
        # Any invalid identity, missing schema, corrupted
        # permission or database failure denies access.
        return False
