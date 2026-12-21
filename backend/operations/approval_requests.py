"""Session-bound approval request service candidate."""

from contextlib import ExitStack
from uuid import UUID, uuid4

from fastapi import HTTPException

from backend.authentication.sessions import session_manager
from backend.database.transactions import read_transaction
from backend.database.approval_schema_v5 import (
    verify_approval_schema,
)
from backend.permissions.session_bound_permissions import (
    _authorized_write,
    resolve_current_admin,
)
from backend.permissions.department_association import (
    get_effective_department_id,
)
from backend.audit.logger import log_event


def _require_namespace(connection):
    if connection.execute(
        "SELECT 1 FROM temp.sqlite_schema "
        "WHERE type IN ('table','view','trigger') LIMIT 1"
    ).fetchone() is not None:
        raise HTTPException(503, "Approval unavailable")


def _department(connection, actor_id):
    department_id = get_effective_department_id(
        connection, actor_id
    )

    if type(department_id) is not str or not department_id:
        raise HTTPException(403, "Access denied")

    return department_id


def _validate_leave_id(value):
    if type(value) is not str:
        raise HTTPException(422, "Invalid leave request")

    try:
        parsed = UUID(value)
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(
            422, "Invalid leave request"
        ) from None

    if value not in (parsed.hex, str(parsed)):
        raise HTTPException(422, "Invalid leave request")


def submit_approval_request(connection, token, leave_request_id):
    _validate_leave_id(leave_request_id)

    with _authorized_write(connection, token) as actor_id:
        _require_namespace(connection)
        verify_approval_schema(connection)

        actor = resolve_current_admin(connection, token)

        if actor["user_id"] != actor_id:
            raise HTTPException(403, "Access denied")

        department_id = _department(connection, actor_id)

        rows = connection.execute(
            """
            SELECT lr.id, p.id, p.user_id, p.department_id,
                   p.active, d.is_active
            FROM main.ax_leave_requests AS lr
            JOIN main.ax_personnel AS p
              ON p.id=lr.personnel_id
            JOIN main.departments AS d
              ON d.department_id=p.department_id
            WHERE lr.id=?
              AND lr.created_by=?
              AND p.department_id=?
            LIMIT 2
            """,
            (leave_request_id, actor_id, department_id)
        ).fetchall()

        if len(rows) != 1:
            raise HTTPException(403, "Access denied")

        leave_id, personnel_id, subject_id, dept, active, dept_active = rows[0]

        if active != 1 or dept_active != 1:
            raise HTTPException(403, "Access denied")

        if subject_id is not None:
            if _department(connection, subject_id) != dept:
                raise HTTPException(403, "Access denied")

        if connection.execute(
            "SELECT 1 FROM main.ax_approval_requests "
            "WHERE leave_request_id=?",
            (leave_id,)
        ).fetchone() is not None:
            raise HTTPException(409, "Approval request exists")

        if connection.execute(
            "SELECT 1 FROM main.ax_leave_ledger "
            "WHERE request_id=?",
            (leave_id,)
        ).fetchone() is not None:
            raise HTTPException(409, "Leave request already processed")

        identity = str(uuid4())

        inserted = connection.execute(
            """
            INSERT INTO main.ax_approval_requests
            (id, leave_request_id, requester_id,
             personnel_id, subject_user_id, department_id)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                identity, leave_id, actor_id,
                personnel_id, subject_id, department_id
            )
        )

        if inserted.rowcount != 1:
            raise HTTPException(409, "Approval submission conflict")

        event_id = log_event(
            connection,
            actor=actor,
            module="operations",
            action="APPROVAL_SUBMITTED",
            result="success",
            target_type="approval_request",
            target_id=identity,
            details="Approval request submitted",
        )

        event = connection.execute(
            "SELECT user_id,result FROM main.audit_logs "
            "WHERE event_id=?",
            (event_id,)
        ).fetchone()

        if event is None or tuple(event) != (actor_id, "success"):
            raise HTTPException(503, "Approval audit unavailable")

        result = {
            "id": identity,
            "leave_request_id": leave_id,
            "state": "PENDING",
        }

    return result


def list_approval_requests(connection, token, limit=100, offset=0):
    if type(limit) is not int or not 1 <= limit <= 500:
        raise HTTPException(422, "Invalid page size")

    if type(offset) is not int or not 0 <= offset <= 1000000:
        raise HTTPException(422, "Invalid page offset")

    if connection.in_transaction:
        raise HTTPException(503, "Approval unavailable")

    with ExitStack() as guard:
        with read_transaction(connection):
            guard.enter_context(
                session_manager.coordination()
            )

            _require_namespace(connection)
            verify_approval_schema(connection)

            actor = resolve_current_admin(connection, token)
            department_id = _department(
                connection, actor["user_id"]
            )

            cursor = connection.execute(
                """
                SELECT ar.id, ar.leave_request_id,
                       ar.requester_id, ar.personnel_id,
                       ar.subject_user_id, ar.department_id,
                       ar.created_at,
                       COALESCE(ad.decision,'PENDING') AS state
                FROM main.ax_approval_requests AS ar
                JOIN main.ax_personnel AS p
                  ON p.id=ar.personnel_id
                JOIN main.departments AS d
                  ON d.department_id=ar.department_id
                LEFT JOIN main.ax_approval_decisions AS ad
                  ON ad.approval_request_id=ar.id
                WHERE ar.department_id=?
                  AND p.department_id=ar.department_id
                  AND p.user_id IS ar.subject_user_id
                  AND p.active=1
                  AND d.is_active=1
                ORDER BY ar.id
                LIMIT ? OFFSET ?
                """,
                (department_id, limit, offset)
            )

            columns = tuple(
                item[0] for item in cursor.description
            )

            rows = [
                dict(zip(columns, row))
                for row in cursor.fetchall()
            ]

            confirmed = resolve_current_admin(
                connection, token
            )

            if confirmed != actor:
                raise HTTPException(403, "Access denied")

            if _department(
                connection, confirmed["user_id"]
            ) != department_id:
                raise HTTPException(403, "Access denied")

    return rows
