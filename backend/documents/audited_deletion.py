"""Transaction-bound audited deletion for the V5 candidate.

Physical files are retained. No production router registration.
"""

import json

from fastapi import HTTPException

from backend.audit.logger import log_event
from backend.documents.audited_creation import (
    canonical_admin,
    creation_snapshot,
)
from backend.documents.http_resource_adapters import (
    require_record_write_context,
)
from backend.permissions.api_policy import ResourceGuard
from backend.permissions.http_policy_enforcement import (
    execute_http_policy,
)
from backend.permissions.database_authorization import (
    valid_record_id,
)
from backend.permissions.record_identity import (
    record_identity_state,
)
from backend.permissions.record_id_allocator import (
    require_allocator_context,
)

AUDITED_DELETION_VERSION = "1.0.0"


class AuditedDeletionError(RuntimeError):
    pass


def delete_audited_record(connection, actor_id, record_id):

    if not valid_record_id(record_id):
        raise HTTPException(404, "Record not found")

    require_allocator_context(connection)

    connection.execute(
        "SAVEPOINT aeronex_audited_deletion"
    )

    try:

        actor = canonical_admin(connection, actor_id)

        row = connection.execute(
            "SELECT id,code,kind,filename,stored "
            "FROM main.records WHERE id=?",
            (record_id,),
        ).fetchone()

        if row is None:
            raise HTTPException(404, "Record not found")

        if record_identity_state(
            connection, record_id
        ) != "ACTIVE":
            raise AuditedDeletionError(
                "Invalid record identity"
            )

        if row[0] != record_id:
            raise AuditedDeletionError(
                "Record identity mismatch"
            )

        code = row[1]
        kind = row[2]

        if kind == "topic":

            dependent = connection.execute(
                "SELECT id FROM main.records "
                "WHERE id<>? AND "
                "(code=? OR substr(code,1,?)=?) "
                "LIMIT 1",
                (
                    record_id,
                    code,
                    len(code) + 1,
                    code + "-",
                ),
            ).fetchone()

            if dependent is not None:
                raise HTTPException(
                    409,
                    "Topic contains dependent records",
                )

        snapshot = creation_snapshot(
            connection, record_id
        )

        audit_before = connection.execute(
            "SELECT COUNT(*) FROM main.audit_logs"
        ).fetchone()[0]

        result = connection.execute(
            "DELETE FROM main.records WHERE id=?",
            (record_id,),
        )

        if result.rowcount != 1:
            raise AuditedDeletionError(
                "Unexpected deletion count"
            )

        if connection.execute(
            "SELECT 1 FROM main.records WHERE id=?",
            (record_id,),
        ).fetchone() is not None:
            raise AuditedDeletionError(
                "Record deletion incomplete"
            )

        if record_identity_state(
            connection, record_id
        ) != "RETIRED":
            raise AuditedDeletionError(
                "Record identity was not retained"
            )

        event_id = log_event(
            connection,
            actor=actor,
            module="documents",
            action="RECORD_DELETED",
            target_type="record",
            target_id=record_id,
            old_value=snapshot,
            details="",
        )

        event = connection.execute(
            "SELECT user_id,username,role,module,action,"
            "target_type,target_id,result,old_value,"
            "new_value,details "
            "FROM main.audit_logs WHERE event_id=?",
            (event_id,),
        ).fetchone()

        expected = (
            actor["user_id"],
            actor["name"],
            actor["role"],
            "documents",
            "RECORD_DELETED",
            "record",
            str(record_id),
            "success",
        )

        if (
            event is None
            or tuple(event[:8]) != expected
            or json.loads(event[8]) != snapshot
            or event[9] is not None
            or event[10] != ""
        ):
            raise AuditedDeletionError(
                "Deletion audit verification failed"
            )

        audit_after = connection.execute(
            "SELECT COUNT(*) FROM main.audit_logs"
        ).fetchone()[0]

        if audit_after != audit_before + 1:
            raise AuditedDeletionError(
                "Unexpected audit event count"
            )

        connection.execute(
            "RELEASE aeronex_audited_deletion"
        )

        return {
            "record_id": record_id,
            "deleted": True,
            "physical_file_deleted": False,
        }

    except BaseException:

        connection.execute(
            "ROLLBACK TO aeronex_audited_deletion"
        )

        connection.execute(
            "RELEASE aeronex_audited_deletion"
        )

        raise


def delete_http_record(
    request,
    connection,
    *,
    cookie_name,
    record_id,
):

    if not valid_record_id(record_id):
        raise HTTPException(404, "Record not found")

    def operation(c, actor):
        return delete_audited_record(
            c,
            actor["user_id"],
            record_id,
        )

    return execute_http_policy(
        request,
        connection,
        route_template="/api/records/{id}",
        cookie_name=cookie_name,
        resource_guard=ResourceGuard.RECORD_WRITE,
        resource_check=require_record_write_context,
        operation=operation,
    )
