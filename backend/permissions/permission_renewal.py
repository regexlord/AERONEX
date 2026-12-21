'''Candidate renewal-capable permission schema.

Installs fresh V2 permission tables only.
Never modifies existing production tables.
Caller owns the write transaction.
'''

from datetime import datetime, timezone

from backend.permissions.model import (
    PermissionOrigin,
    PermissionRule,
)
from backend.permissions.departments import normalize_utc
from backend.permissions.department_repository import (
    require_write_context,
    require_admin_identity,
)
from backend.permissions.department_permission_repository import (
    SCHEMA_STATEMENTS,
    grant_department_permission,
)
from backend.permissions.individual_permission_repository import (
    SCHEMA,
    grant_individual_permission,
    require_target_exists,
)
from backend.permissions.permission_lifecycle import (
    install_permission_lifecycle_schema,
    load_permission_metadata,
    table_names,
    PermissionLifecycleError,
)
from backend.permissions.permission_metadata import (
    PermissionStatus,
    permission_status,
)

PERMISSION_RENEWAL_VERSION = "1.0.0"

DEFINITIONS = (
    (
        PermissionOrigin.INDIVIDUAL,
        "user_id",
        SCHEMA,
        "individual_v2_no_replace",
    ),
    (
        PermissionOrigin.DEPARTMENT,
        "department_id",
        SCHEMA_STATEMENTS,
        "department_permissions_prevent_replacement",
    ),
)


def install_renewal_permission_schema(connection):
    require_write_context(connection)

    # Fresh installation only. Existing schemas must be
    # migrated separately using a verified migration.

    for origin, subject, statements, old_trigger in DEFINITIONS:
        parent, revocations = table_names(origin)

        unique = f"UNIQUE({subject},scope,target,effect),"

        removed_unique = 0
        removed_trigger = 0

        for statement in statements:
            if unique in statement:
                statement = statement.replace(unique, "", 1)
                removed_unique += 1

            if f"CREATE TRIGGER {old_trigger}" in statement:
                removed_trigger += 1
                continue

            connection.execute(statement)

        if removed_unique != 1 or removed_trigger != 1:
            raise PermissionLifecycleError(
                "Unexpected candidate schema definition"
            )

        connection.execute(f'''
            CREATE INDEX idx_{parent}_renewal_key
            ON {parent}({subject},scope,target,effect)
        ''')

    install_permission_lifecycle_schema(connection)

    for origin, subject, _, _ in DEFINITIONS:
        parent, revocations = table_names(origin)

        # Protect primary-key replacement even when
        # recursive_triggers is disabled.

        connection.execute(f'''
            CREATE TRIGGER {parent}_renewal_no_replace
            BEFORE INSERT ON {parent}
            WHEN EXISTS (
                SELECT 1 FROM {parent}
                WHERE id=NEW.id
            )
            BEGIN
                SELECT RAISE(
                    ABORT,'Permission identity already exists'
                );
            END
        ''')

        # Reject overlapping or pending identical grants.
        # Both effects may coexist; DENY precedence is
        # enforced by the permission resolver.

        connection.execute(f'''
            CREATE TRIGGER {parent}_renewal_no_overlap
            BEFORE INSERT ON {parent}
            WHEN EXISTS (
                SELECT 1
                FROM {parent} p
                LEFT JOIN {revocations} r
                    ON r.permission_id=p.id
                WHERE p.{subject}=NEW.{subject}
                  AND p.scope=NEW.scope
                  AND p.target=NEW.target
                  AND p.effect=NEW.effect
                  AND (
                      p.created_at>NEW.created_at
                      OR (
                          (
                              p.expires_at IS NULL
                              OR p.expires_at>NEW.created_at
                          )
                          AND (
                              r.revoked_at IS NULL
                              OR r.revoked_at>NEW.created_at
                          )
                      )
                  )
            )
            BEGIN
                SELECT RAISE(
                    ABORT,'Overlapping permission grant'
                );
            END
        ''')


def grant_permission_with_renewal(
    connection,
    actor_id,
    subject_id,
    rule,
    *,
    reason,
    description="",
    expires_at=None,
    now=None,
):
    require_admin_identity(connection, actor_id)

    if type(rule) is not PermissionRule:
        raise ValueError("Invalid permission rule")

    current = normalize_utc(
        datetime.now(timezone.utc) if now is None else now
    )

    parent, _ = table_names(rule.origin)

    subject = (
        "user_id"
        if rule.origin is PermissionOrigin.INDIVIDUAL
        else "department_id"
    )

    # Use the same candidate target validation for both
    # individual and department grants.

    validation_rule = PermissionRule(
        rule.scope,
        rule.target,
        rule.effect,
        PermissionOrigin.INDIVIDUAL,
    )

    require_target_exists(connection, validation_rule)

    rows = connection.execute(f'''
        SELECT id FROM {parent}
        WHERE {subject}=?
          AND scope=?
          AND target=?
          AND effect=?
        ORDER BY id
    ''',(
        subject_id,
        rule.scope.value,
        rule.target,
        rule.effect.value,
    )).fetchall()

    # Parse all historical metadata before granting.
    # Corrupt history must not be silently ignored.

    for row in rows:
        metadata = load_permission_metadata(
            connection, rule.origin, row[0]
        )

        status = permission_status(
            metadata, now=current
        )

        if status not in (
            PermissionStatus.EXPIRED,
            PermissionStatus.REVOKED,
        ):
            raise PermissionLifecycleError(
                "Active or pending identical permission"
            )

    grant = (
        grant_individual_permission
        if rule.origin is PermissionOrigin.INDIVIDUAL
        else grant_department_permission
    )

    return grant(
        connection,
        actor_id,
        subject_id,
        rule,
        reason=reason,
        description=description,
        expires_at=expires_at,
        now=current,
    )
