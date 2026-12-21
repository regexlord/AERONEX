"""Transaction-bound record creation for the V5 candidate."""

from backend.audit.logger import log_event

from backend.documents.record_creation import (
    create_manual_record,
    create_uploaded_record,
)

from backend.permissions.record_id_allocator import (
    require_allocator_context,
)

from backend.permissions.department_repository import (
    require_admin_identity,
)

from backend.permissions.roles import is_admin


AUDITED_CREATION_VERSION = "1.0.0"


class AuditedCreationError(RuntimeError):
    """Record creation or audit verification failed."""


def canonical_admin(connection, actor_id):

    require_allocator_context(connection)

    # Obtain write intent before checking the actor.
    connection.execute(
        "UPDATE main.records SET id=id WHERE 0"
    )

    require_admin_identity(connection, actor_id)

    row = connection.execute(
        "SELECT name,role,user_id,digest "
        "FROM main.users WHERE user_id=?",
        (actor_id,),
    ).fetchone()

    if (
        row is None
        or row[2] != actor_id
        or not is_admin(row[1])
        or not row[3]
        or row[3] == "!disabled"
    ):
        raise AuditedCreationError(
            "Active administrator required"
        )

    return {
        "name": row[0],
        "role": row[1],
        "user_id": row[2],
    }


def creation_snapshot(connection, record_id):

    row = connection.execute(
        "SELECT code,title,kind,platform,part,restricted "
        "FROM main.records WHERE id=?",
        (record_id,),
    ).fetchone()

    if row is None:
        raise AuditedCreationError(
            "Created record not found"
        )

    return dict(zip(
        (
            "code",
            "title",
            "kind",
            "platform",
            "part",
            "restricted",
        ),
        tuple(row),
    ))


def verify_creation_event(
    connection,
    event_id,
    actor,
    record_id,
    action,
    expected_snapshot,
    details,
):

    import json

    row = connection.execute(
        "SELECT user_id,username,role,module,action,"
        "target_type,target_id,result,old_value,"
        "new_value,details "
        "FROM main.audit_logs WHERE event_id=?",
        (event_id,),
    ).fetchone()

    if row is None:
        raise AuditedCreationError(
            "Creation audit event missing"
        )

    expected = (
        actor["user_id"],
        actor["name"],
        actor["role"],
        "documents",
        action,
        "record",
        str(record_id),
        "success",
        None,
    )

    if tuple(row[:9]) != expected:
        raise AuditedCreationError(
            "Creation audit identity mismatch"
        )

    if (
        json.loads(row[9]) != expected_snapshot
        or row[10] != details
    ):
        raise AuditedCreationError(
            "Creation audit snapshot mismatch"
        )


def create_audited_record(
    connection,
    actor_id,
    *,
    code,
    title,
    kind,
    platform="",
    part="",
    restricted=0,
    filename=None,
    stored=None,
):

    require_allocator_context(connection)

    connection.execute(
        "SAVEPOINT aeronex_audited_creation"
    )

    try:

        actor = canonical_admin(
            connection,
            actor_id,
        )

        fields = {
            "code": code,
            "title": title,
            "kind": kind,
            "platform": platform,
            "part": part,
            "restricted": restricted,
        }

        if filename is None and stored is None:

            record_id = create_manual_record(
                connection,
                **fields,
            )

            action = (
                "TOPIC_CREATED"
                if kind == "topic"
                else "RECORD_CREATED"
            )

            details = ""

        else:

            record_id = create_uploaded_record(
                connection,
                filename=filename,
                stored=stored,
                **fields,
            )

            action = "FILE_UPLOADED"
            details = "File uploaded successfully"

        values = creation_snapshot(
            connection,
            record_id,
        )

        event_id = log_event(
            connection,
            actor=actor,
            module="documents",
            action=action,
            target_type="record",
            target_id=record_id,
            new_value=values,
            details=details,
        )

        verify_creation_event(
            connection,
            event_id,
            actor,
            record_id,
            action,
            values,
            details,
        )

        connection.execute(
            "RELEASE aeronex_audited_creation"
        )

        return record_id

    except BaseException:

        connection.execute(
            "ROLLBACK TO aeronex_audited_creation"
        )

        connection.execute(
            "RELEASE aeronex_audited_creation"
        )

        raise
