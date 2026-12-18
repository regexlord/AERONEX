'''Candidate identity-aware permission rule loader.

Requires immutable record identities, branch bindings
and lifecycle-aware permission metadata.

Caller owns authentication and database transaction.
No production route integration or legacy fallback.
'''

from datetime import datetime, timezone

from backend.permissions.model import (
    PermissionRule,
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
)
from backend.permissions.departments import (
    validate_identity,
    normalize_utc,
)
from backend.permissions.department_association import (
    get_effective_department_id,
)
from backend.permissions.individual_permission_repository import (
    VALID_CATEGORIES,
    MAX_RECORD_ID,
)
from backend.permissions.permission_lifecycle import (
    table_names,
    load_permission_metadata,
    validate_permission_id,
)
from backend.permissions.permission_metadata import (
    PermissionStatus,
    permission_status,
)
from backend.permissions.roles import (
    is_valid_role,
    requires_record_permission,
)
from backend.permissions.rule_loader import (
    require_read_context,
    LoadedPermissionRules,
    PermissionLoadingError,
)
from backend.permissions.active_rule_loader import (
    require_lifecycle_schema,
)
from backend.permissions.branch_binding import (
    binding_table,
)
from backend.permissions.branch_identity import (
    BranchIdentity,
)
from backend.permissions.record_identity import (
    record_identity_state,
)


from backend.permissions.field_metadata_v3 import (
    validate_field_metadata_batch,
    permission_statuses_at,
)
from backend.permissions.batch_record_identity_v2 import (
    load_record_identity_states,
)

from backend.permissions.batch_branch_identity import (
    load_branch_identity_states,
)

IDENTITY_RULE_LOADER_VERSION = "11.0.0"


def require_identity_schema(connection):
    require_read_context(connection)

    databases = connection.execute(
        "PRAGMA database_list"
    ).fetchall()

    if any(row[1] not in ("main", "temp")
           for row in databases):
        raise PermissionLoadingError(
            "Attached databases are not supported"
        )

    if connection.execute(
        "SELECT 1 FROM sqlite_temp_master LIMIT 1"
    ).fetchone() is not None:
        raise PermissionLoadingError(
            "Temporary schema objects are not supported"
        )

    require_lifecycle_schema(connection)

    required_tables = {
        "record_identity_registry",
        "departments",
        "users",
        "records",
        *(
            binding_table(origin)
            for origin in PermissionOrigin
        ),
    }

    required_triggers = {
        "records_attributes_immutable",
        "records_attributes_insert_guard",
        "records_branch_delete_guard",
        "records_identity_insert_guard",
        "records_identity_register",
        "records_identity_update_guard",
        "record_identity_registry_no_update",
        "record_identity_registry_no_delete",
        "record_identity_registry_no_replace",
    }

    for origin in PermissionOrigin:
        parent, _ = table_names(origin)
        binding = binding_table(origin)

        required_triggers.update({
            parent + "_branch_bind",
            parent + "_branch_target_guard",
            binding + "_no_update",
            binding + "_no_delete",
            binding + "_insert_guard",
        })

    objects = connection.execute(
        "SELECT type,name FROM sqlite_master "
        "WHERE type IN ('table','trigger')"
    ).fetchall()

    tables = {
        row[1] for row in objects
        if row[0] == "table"
    }

    triggers = {
        row[1] for row in objects
        if row[0] == "trigger"
    }

    if not required_tables.issubset(tables):
        raise PermissionLoadingError(
            "Incomplete identity permission schema"
        )

    if not required_triggers.issubset(triggers):
        raise PermissionLoadingError(
            "Missing identity protection triggers"
        )


def load_identity_subject_rules_v11(
    connection,
    origin,
    subject_id,
    *,
    now,
):
    require_identity_schema(connection)

    return _load_verified_subject_rules(
        connection,
        origin,
        subject_id,
        now=now,
    )


def _load_verified_subject_rules(
    connection,
    origin,
    subject_id,
    *,
    now,
):
    require_read_context(connection)

    try:
        validate_identity(subject_id)
        current = normalize_utc(now)

        parent, revocations = table_names(origin)
        binding = binding_table(origin)

        subject = (
            "user_id"
            if origin is PermissionOrigin.INDIVIDUAL
            else "department_id"
        )

        rows = connection.execute(f'''
            SELECT p.id,p.{subject},
                   p.scope,p.target,p.effect,
                   b.record_id,
                   p.granted_by,p.reason,p.description,
                   p.created_at,p.expires_at,
                   v.revoked_at,v.revoked_by,v.reason
            FROM main.{parent} p
            LEFT JOIN main.{binding} b
                ON b.permission_id=p.id
            LEFT JOIN main.{revocations} v
                ON v.permission_id=p.id
            WHERE p.{subject}=?
            ORDER BY p.id
        ''', (subject_id,)).fetchall()

        metadata_rows = validate_field_metadata_batch(
            [tuple(row[6:14]) for row in rows]
        )

        if len(metadata_rows) != len(rows):
            raise ValueError("Metadata result count mismatch")

        record_targets = set()
        permission_ids = set()
        prepared = []

        for row in rows:
            permission_id = row[0]
            validate_permission_id(permission_id)

            if permission_id in permission_ids:
                raise ValueError("Duplicate permission identity")

            permission_ids.add(permission_id)

            if row[1] != subject_id:
                raise ValueError("Permission subject mismatch")

            rule = PermissionRule(
                _decode_scope(row[2]),
                row[3],
                _decode_effect(row[4]),
                origin,
            )

            target = rule.target
            target_identity = target

            if rule.scope is PermissionScope.CATEGORY:
                if target not in VALID_CATEGORIES:
                    raise ValueError("Invalid category")

            elif rule.scope is PermissionScope.RECORD:
                if (
                    not target.isascii()
                    or not target.isdigit()
                    or len(target) > 19
                    or target.startswith("0")
                ):
                    raise ValueError("Invalid record target")

                target_identity = int(target)

                if not 0 < target_identity <= MAX_RECORD_ID:
                    raise ValueError("Invalid record target")

                record_targets.add(target_identity)

            elif rule.scope is PermissionScope.BRANCH:
                if (
                    len(target) > 512
                    or not target.isascii()
                    or target != target.upper()
                    or not all(
                        segment and segment.isalnum()
                        for segment in target.split("-")
                    )
                ):
                    raise ValueError("Invalid branch target")

            else:
                raise ValueError("Invalid permission scope")

            prepared.append((rule, target_identity))

        record_states = load_record_identity_states(
            connection,
            record_targets,
        )

        if set(record_states) != record_targets:
            raise ValueError("Record identity result mismatch")


        branch_identities = set()

        for row, prepared_rule in zip(rows, prepared):

            rule, _ = prepared_rule

            if rule.scope is PermissionScope.BRANCH:

                if row[5] is None:
                    raise ValueError(
                        "Missing branch identity binding"
                    )

                branch_identities.add(
                    BranchIdentity(
                        row[5],
                        rule.target,
                    )
                )

            elif row[5] is not None:

                raise ValueError(
                    "Unexpected branch binding"
                )

        branch_states = load_branch_identity_states(
            connection,
            branch_identities,
        )

        if set(branch_states) != branch_identities:
            raise ValueError(
                "Branch identity result mismatch"
            )

        active = []
        active_keys = set()

        statuses = permission_statuses_at(
            metadata_rows,
            now=current,
        )

        if len(statuses) != len(rows):
            raise ValueError("Lifecycle result count mismatch")

        for row, status, prepared_rule in zip(
            rows, statuses, prepared
        ):
            permission_id = row[0]
            rule, target_identity = prepared_rule

            target_state = "ACTIVE" 

            if rule.scope is PermissionScope.BRANCH:
                if row[5] is None:
                    raise ValueError(
                        "Missing branch identity binding"
                    )

                # Parent and immutable binding were loaded
                # together in the current transaction.
                # Validate the exact bound identity below.
                identity = BranchIdentity(
                    row[5],
                    rule.target,
                )

                target_state = branch_states[identity]

                target_identity = identity.record_id

            else:
                if row[5] is not None:
                    raise ValueError(
                        "Unexpected branch binding"
                    )

                if rule.scope is PermissionScope.RECORD:
                    target_state = record_states[
                        target_identity
                    ]

                    if target_state == "UNKNOWN":
                        raise ValueError(
                            "Unregistered record target"
                        )

            if target_state == "RETIRED":
                continue

            if target_state != "ACTIVE":
                raise ValueError(
                    "Invalid target identity state"
                )

            if status is not PermissionStatus.ACTIVE:
                continue

            key = (
                rule.scope,
                target_identity,
                rule.effect,
            )

            if key in active_keys:
                raise ValueError(
                    "Duplicate active identity permission"
                )

            active_keys.add(key)
            active.append(rule)

        return tuple(active)

    except Exception as exc:
        raise PermissionLoadingError(
            "Identity subject permission loading failed"
        ) from exc


def load_effective_permission_rules_v11(
    connection,
    user_id,
    *,
    now=None,
):
    require_read_context(connection)

    try:
        require_identity_schema(connection)
        validate_identity(user_id)

        current = normalize_utc(
            datetime.now(timezone.utc)
            if now is None else now
        )

        user = connection.execute(
            "SELECT user_id,role,digest "
            "FROM users WHERE user_id=?",
            (user_id,),
        ).fetchone()

        if (
            user is None
            or user[0] != user_id
            or user[2] == "!disabled"
            or not is_valid_role(user[1])
        ):
            raise PermissionLoadingError(
                "Active valid user required"
            )

        role = user[1]

        if not requires_record_permission(role):
            return LoadedPermissionRules(
                user_id,role,None,(),(),current
            )

        department_id = get_effective_department_id(
            connection,
            user_id,
        )

        individual = _load_verified_subject_rules(
            connection,
            PermissionOrigin.INDIVIDUAL,
            user_id,
            now=current,
        )

        department = ()

        if department_id is not None:
            department = _load_verified_subject_rules(
                connection,
                PermissionOrigin.DEPARTMENT,
                department_id,
                now=current,
            )

        return LoadedPermissionRules(
            user_id,
            role,
            department_id,
            individual,
            department,
            current,
        )

    except PermissionLoadingError:
        raise

    except Exception as exc:
        raise PermissionLoadingError(
            "Identity permission loading failed"
        ) from exc


from types import MappingProxyType

_SCOPE_VALUES = MappingProxyType({
    member.value: member
    for member in PermissionScope
})

_EFFECT_VALUES = MappingProxyType({
    member.value: member
    for member in PermissionEffect
})


def _decode_scope(value):
    if type(value) is not str:
        raise ValueError("Invalid permission scope")

    result = _SCOPE_VALUES.get(value)

    if result is None:
        raise ValueError("Invalid permission scope")

    return result


def _decode_effect(value):
    if type(value) is not str:
        raise ValueError("Invalid permission effect")

    result = _EFFECT_VALUES.get(value)

    if result is None:
        raise ValueError("Invalid permission effect")

    return result
