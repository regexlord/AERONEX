"""Atomic department and membership audit services."""

from contextlib import nullcontext

from backend.database.audit_integration_v5 import (
    audit_write_scope,
    schema_version,
)


import uuid

from datetime import datetime, timezone

from backend.audit.permission_audit import (
    canonical_actor,
    encode_snapshot,
    PermissionAuditError,
)

from backend.permissions.audited_mutations import (
    mutation_boundary,
)

from backend.permissions.departments import (
    validate_identity,
)

from backend.permissions.department_repository import (
    insert_department,
    edit_department,
    change_department_status,
    get_department,
)

from backend.permissions.department_association import (
    assign_user_department,
    remove_user_department,
    get_user_department_id,
)


AUDITED_DEPARTMENT_VERSION = "1.0.0"

DEPARTMENT_ACTIONS = frozenset({
    "DEPARTMENT_CREATED",
    "DEPARTMENT_UPDATED",
    "DEPARTMENT_ACTIVATED",
    "DEPARTMENT_DEACTIVATED",
})

MEMBERSHIP_ACTIONS = frozenset({
    "DEPARTMENT_MEMBER_ASSIGNED",
    "DEPARTMENT_MEMBER_TRANSFERRED",
    "DEPARTMENT_MEMBER_REMOVED",
})


def department_snapshot(department):

    if department is None:
        return None

    return {
        "department_id": department.department_id,
        "is_active": department.is_active,
        "created_by": department.created_by,
        "created_at": department.created_at.isoformat(),
        "updated_at": department.updated_at.isoformat(),
    }


def membership_snapshot(connection, user_id):

    validate_identity(user_id)

    rows = connection.execute(
        "SELECT user_id,department_id "
        "FROM main.users WHERE user_id=?",
        (user_id,),
    ).fetchall()

    if len(rows) != 1:
        raise PermissionAuditError(
            "Membership target unavailable"
        )

    department_id = rows[0][1]

    if department_id is not None:
        validate_identity(department_id)

    return {
        "user_id": user_id,
        "department_id": department_id,
    }


def write_department_event(
    connection,
    actor_id,
    *,
    action,
    target_id,
    old_snapshot,
    new_snapshot,
    changed_fields=(),
):

    validate_identity(target_id)

    if action in DEPARTMENT_ACTIONS:
        target_type = "department"

    elif action in MEMBERSHIP_ACTIONS:
        target_type = "department_membership"

    else:
        raise PermissionAuditError(
            "Invalid department audit action"
        )

    actor = canonical_actor(
        connection, actor_id
    )

    allowed_fields = {
        "name",
        "description",
        "is_active",
        "department_id",
    }

    if not set(changed_fields) <= allowed_fields:
        raise PermissionAuditError(
            "Invalid audit field"
        )

    event_id = str(uuid.uuid4())

    timestamp = datetime.now(
        timezone.utc
    ).isoformat(
        timespec="milliseconds"
    ).replace("+00:00", "Z")

    details = encode_snapshot({
        "changed_fields": sorted(
            set(changed_fields)
        ),
    })

    expected = (
        event_id,
        timestamp,
        actor[0],
        actor[1],
        actor[2],
        "permissions",
        action,
        target_type,
        target_id,
        (
            None
            if old_snapshot is None
            else encode_snapshot(old_snapshot)
        ),
        encode_snapshot(new_snapshot),
        "success",
        details,
    )

    ax_c4_department_parameters = (
        expected
    )
    ax_c4_department_scope = (
        audit_write_scope(connection, ax_c4_department_parameters[0])
        if schema_version(connection) == 5
        else nullcontext(connection)
    )
    with ax_c4_department_scope:
        connection.execute(
            """
            INSERT INTO main.audit_logs (
                event_id,timestamp,user_id,
                username,role,module,action,
                target_type,target_id,
                old_value,new_value,result,details
            )
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            ax_c4_department_parameters,
        )

    rows = connection.execute(
        """
        SELECT event_id,timestamp,user_id,
               username,role,module,action,
               target_type,target_id,
               old_value,new_value,result,details
        FROM main.audit_logs
        WHERE event_id=?
        """,
        (event_id,),
    ).fetchall()

    if (
        len(rows) != 1
        or tuple(rows[0]) != expected
    ):
        raise PermissionAuditError(
            "Department audit verification failed"
        )

    return event_id


def create_audited_department(
    connection,
    actor_id,
    name,
    *,
    description="",
    now=None,
):

    with mutation_boundary(
        connection, actor_id
    ):

        result = insert_department(
            connection,
            actor_id,
            name,
            description=description,
            now=now,
        )

        write_department_event(
            connection,
            actor_id,
            action="DEPARTMENT_CREATED",
            target_id=result.department_id,
            old_snapshot=None,
            new_snapshot=department_snapshot(result),
            changed_fields=(
                "name",
                "description",
                "is_active",
            ),
        )

    return result


def edit_audited_department(
    connection,
    actor_id,
    department_id,
    *,
    name=None,
    description=None,
    now=None,
):

    with mutation_boundary(
        connection, actor_id
    ):

        previous = get_department(
            connection, department_id
        )

        if previous is None:
            raise PermissionAuditError(
                "Department unavailable"
            )

        edit_department(
            connection,
            actor_id,
            department_id,
            name=name,
            description=description,
            now=now,
        )

        result = get_department(
            connection, department_id
        )

        changed = tuple(
            field
            for field in ("name", "description")
            if getattr(previous, field)
            != getattr(result, field)
        )

        if changed or previous != result:

            write_department_event(
                connection,
                actor_id,
                action="DEPARTMENT_UPDATED",
                target_id=department_id,
                old_snapshot=department_snapshot(
                    previous
                ),
                new_snapshot=department_snapshot(
                    result
                ),
                changed_fields=changed,
            )

    return result


def set_audited_department_status(
    connection,
    actor_id,
    department_id,
    active,
    *,
    now=None,
):

    if type(active) is not bool:
        raise ValueError(
            "Invalid department status"
        )

    with mutation_boundary(
        connection, actor_id
    ):

        previous = get_department(
            connection, department_id
        )

        if previous is None:
            raise PermissionAuditError(
                "Department unavailable"
            )

        if previous.is_active == active:
            return previous

        change_department_status(
            connection,
            actor_id,
            department_id,
            active,
            now=now,
        )

        result = get_department(
            connection, department_id
        )

        if result.is_active != active:
            raise PermissionAuditError(
                "Department status mismatch"
            )

        write_department_event(
            connection,
            actor_id,
            action=(
                "DEPARTMENT_ACTIVATED"
                if active
                else "DEPARTMENT_DEACTIVATED"
            ),
            target_id=department_id,
            old_snapshot=department_snapshot(
                previous
            ),
            new_snapshot=department_snapshot(
                result
            ),
            changed_fields=("is_active",),
        )

    return result


def change_audited_membership(
    connection,
    actor_id,
    user_id,
    department_id,
):

    with mutation_boundary(
        connection, actor_id
    ):

        previous = membership_snapshot(
            connection, user_id
        )

        old_department = previous[
            "department_id"
        ]

        if department_id is None:

            remove_user_department(
                connection,
                actor_id,
                user_id,
            )

        else:

            validate_identity(department_id)

            assign_user_department(
                connection,
                actor_id,
                user_id,
                department_id,
            )

        result = membership_snapshot(
            connection, user_id
        )

        if result["department_id"] != department_id:
            raise PermissionAuditError(
                "Membership update mismatch"
            )

        if previous == result:
            return result

        if department_id is None:
            action = "DEPARTMENT_MEMBER_REMOVED"

        elif old_department is None:
            action = "DEPARTMENT_MEMBER_ASSIGNED"

        else:
            action = "DEPARTMENT_MEMBER_TRANSFERRED"

        write_department_event(
            connection,
            actor_id,
            action=action,
            target_id=user_id,
            old_snapshot=previous,
            new_snapshot=result,
            changed_fields=("department_id",),
        )

    return result
