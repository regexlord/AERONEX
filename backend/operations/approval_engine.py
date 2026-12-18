from datetime import datetime, timezone
from uuid import uuid4
import sqlite3

from fastapi import HTTPException

from backend.database.approval_schema_v5 import (
    verify_approval_schema,
    ApprovalSchemaError,
)

from backend.operations.approval_policy import (
    ApprovalContext,
    evaluate_decision,
    valid_identity,
    valid_reason,
    TERMINAL_STATES,
)

from backend.operations.approval_grants import (
    load_approval_grants,
    ApprovalGrantError,
)

from backend.permissions.department_association import (
    get_effective_department_id,
    DepartmentAssociationError,
)

from backend.permissions.session_bound_permissions import (
    _authorized_write,
    resolve_current_admin,
)

from backend.audit.logger import log_event

from backend.database.operations_schema_v5 import (
    verify_operations_schema,
    OperationsSchemaError,
)


VERSION = "1.1.0"


class ApprovalEngineError(RuntimeError):
    pass


class ApprovalDenied(ApprovalEngineError):
    pass


class ApprovalConflict(ApprovalEngineError):
    pass


class ApprovalUnavailable(ApprovalEngineError):
    pass


def _require_clean_schema_namespace(connection):
    row = connection.execute(
        "SELECT name FROM temp.sqlite_schema "
        "WHERE type IN ('table','view','trigger') LIMIT 1"
    ).fetchone()

    if row is not None:
        raise ApprovalUnavailable(
            "Temporary schema objects are not permitted"
        )


def _validate_input(approval_request_id, action, reason):
    if not valid_identity(approval_request_id):
        raise ApprovalDenied("Invalid request identity")

    if type(action) is not str or action not in TERMINAL_STATES:
        raise ApprovalDenied("Invalid decision")

    if not valid_reason(reason):
        raise ApprovalDenied("Invalid reason")


def _load_context(connection, actor, approval_request_id):
    row = connection.execute(
        '''
        SELECT
            r.requester_id,
            r.personnel_id,
            r.subject_user_id,
            r.department_id,
            COALESCE(dec.decision,'PENDING'),
            requester.digest,
            subject.digest,
            p.active,
            d.is_active,
            p.department_id,
            p.user_id,
            lr.created_by,
            lr.personnel_id,
            EXISTS (
                SELECT 1
                FROM main.ax_leave_ledger AS ledger
                WHERE ledger.request_id=r.leave_request_id
            )
        FROM main.ax_approval_requests AS r
        JOIN main.ax_leave_requests AS lr
            ON lr.id=r.leave_request_id
        JOIN main.ax_personnel AS p
            ON p.id=r.personnel_id
        JOIN main.departments AS d
            ON d.department_id=r.department_id
        JOIN main.users AS requester
            ON requester.user_id=r.requester_id
        LEFT JOIN main.users AS subject
            ON subject.user_id=r.subject_user_id
        LEFT JOIN main.ax_approval_decisions AS dec
            ON dec.approval_request_id=r.id
        WHERE r.id=?
        ''',
        (approval_request_id,),
    ).fetchone()

    if row is None:
        raise ApprovalDenied("Approval request unavailable")

    if row[4] != "PENDING":
        raise ApprovalConflict("Request already decided")

    actor_department = get_effective_department_id(
        connection, actor["user_id"]
    )

    requester_active = (
        type(row[5]) is str
        and bool(row[5])
        and row[5] != "!disabled"
    )

    subject_active = (
        row[2] is None
        or (
            type(row[6]) is str
            and bool(row[6])
            and row[6] != "!disabled"
        )
    )

    binding_current = (
        row[9] == row[3]
        and row[10] == row[2]
        and row[11] == row[0]
        and row[12] == row[1]
        and row[13] == 0
    )

    return ApprovalContext(
        actor_id=actor["user_id"],
        requester_id=row[0],
        personnel_id=row[1],
        subject_user_id=row[2],
        department_id=row[3],
        actor_department_id=actor_department,
        role=actor["role"],
        state=row[4],
        session_verified=True,
        actor_active=True,
        requester_active=requester_active,
        subject_active=subject_active,
        personnel_active=row[7] == 1,
        department_active=row[8] == 1,
        binding_current=binding_current,
    )


def _authorize_current(
    connection,
    token,
    expected_actor_id,
    approval_request_id,
    action,
    reason,
):
    actor = resolve_current_admin(connection, token)

    if actor["user_id"] != expected_actor_id:
        raise ApprovalDenied("Session identity changed")

    context = _load_context(
        connection, actor, approval_request_id
    )

    # Reject cross-department decisions before grant lookup.
    # The grant loader retains its independent security checks.
    if context.actor_department_id != context.department_id:
        raise ApprovalDenied("Approval authorization denied")

    grants = ()

    if action != "CANCELLED":
        grants = load_approval_grants(
            connection,
            actor["user_id"],
            context.department_id,
        )

    if not evaluate_decision(
        context,
        action,
        reason,
        grants=grants,
        now=datetime.now(timezone.utc),
    ):
        raise ApprovalDenied("Approval authorization denied")

    return actor


def authorize_approval_decision(
    connection,
    token,
    approval_request_id,
    action,
    reason,
):
    _validate_input(approval_request_id, action, reason)

    try:
        with _authorized_write(connection, token) as actor_id:
            _require_clean_schema_namespace(connection)
            verify_approval_schema(connection)

            _authorize_current(
                connection,
                token,
                actor_id,
                approval_request_id,
                action,
                reason,
            )

        return True

    except HTTPException:
        raise ApprovalDenied(
            "Session authorization denied"
        ) from None

    except DepartmentAssociationError:
        raise ApprovalDenied(
            "Effective department required"
        ) from None

    except (
        ApprovalGrantError,
        ApprovalSchemaError,
        ValueError,
        sqlite3.Error,
    ) as exc:
        raise ApprovalUnavailable(
            "Approval authorization unavailable"
        ) from exc



def _load_leave_debit(connection, approval_request_id):
    if not connection.in_transaction:
        raise ApprovalUnavailable(
            "Active approval transaction required"
        )

    verify_operations_schema(connection)

    rows = connection.execute(
        """
        SELECT
            lr.id,
            lr.personnel_id,
            lr.leave_type_id,
            lr.requested_minutes,
            p.active,
            lt.active,
            EXISTS (
                SELECT 1
                FROM main.ax_leave_ledger AS ledger
                WHERE ledger.request_id=lr.id
            )
        FROM main.ax_approval_requests AS ar
        JOIN main.ax_leave_requests AS lr
            ON lr.id=ar.leave_request_id
        JOIN main.ax_personnel AS p
            ON p.id=lr.personnel_id
        JOIN main.ax_leave_types AS lt
            ON lt.id=lr.leave_type_id
        WHERE ar.id=?
          AND ar.personnel_id=lr.personnel_id
          AND ar.requester_id=lr.created_by
        """,
        (approval_request_id,),
    ).fetchall()

    if len(rows) != 1:
        raise ApprovalConflict(
            "Leave request binding unavailable"
        )

    row = rows[0]

    request_id = row[0]
    personnel_id = row[1]
    leave_type_id = row[2]
    minutes = row[3]

    if (
        type(request_id) is not str
        or not request_id
        or type(personnel_id) is not str
        or not personnel_id
        or type(leave_type_id) is not str
        or not leave_type_id
        or type(minutes) is not int
        or not 1 <= minutes <= 525600
    ):
        raise ApprovalConflict(
            "Invalid persisted leave request"
        )

    if row[4] != 1 or row[5] != 1:
        raise ApprovalConflict(
            "Inactive leave identity"
        )

    if row[6] != 0:
        raise ApprovalConflict(
            "Leave request already debited"
        )

    balance = connection.execute(
        """
        SELECT COALESCE(SUM(minutes_delta),0)
        FROM main.ax_leave_ledger
        WHERE personnel_id=?
          AND leave_type_id=?
        """,
        (personnel_id, leave_type_id),
    ).fetchone()[0]

    if type(balance) is not int or balance < minutes:
        raise ApprovalConflict(
            "Insufficient leave balance"
        )

    return (
        request_id,
        personnel_id,
        leave_type_id,
        minutes,
        balance,
    )


def _insert_leave_debit(
    connection,
    actor_id,
    debit,
    reason,
):
    if not connection.in_transaction:
        raise ApprovalUnavailable(
            "Active approval transaction required"
        )

    (
        request_id,
        personnel_id,
        leave_type_id,
        minutes,
        previous_balance,
    ) = debit

    ledger_id = str(uuid4())

    cursor = connection.execute(
        """
        INSERT INTO main.ax_leave_ledger (
            id,
            personnel_id,
            leave_type_id,
            minutes_delta,
            request_id,
            actor_id,
            reason
        )
        VALUES (?,?,?,?,?,?,?)
        """,
        (
            ledger_id,
            personnel_id,
            leave_type_id,
            -minutes,
            request_id,
            actor_id,
            reason,
        ),
    )

    if cursor.rowcount != 1:
        raise ApprovalConflict(
            "Leave debit was not recorded"
        )

    rows = connection.execute(
        """
        SELECT
            id,
            personnel_id,
            leave_type_id,
            minutes_delta,
            request_id,
            actor_id,
            reason
        FROM main.ax_leave_ledger
        WHERE request_id=?
        """,
        (request_id,),
    ).fetchall()

    expected = (
        ledger_id,
        personnel_id,
        leave_type_id,
        -minutes,
        request_id,
        actor_id,
        reason,
    )

    if len(rows) != 1 or tuple(rows[0]) != expected:
        raise ApprovalUnavailable(
            "Leave debit identity verification failed"
        )

    current_balance = connection.execute(
        """
        SELECT COALESCE(SUM(minutes_delta),0)
        FROM main.ax_leave_ledger
        WHERE personnel_id=?
          AND leave_type_id=?
        """,
        (personnel_id, leave_type_id),
    ).fetchone()[0]

    if (
        type(current_balance) is not int
        or current_balance != previous_balance - minutes
        or current_balance < 0
    ):
        raise ApprovalUnavailable(
            "Leave balance verification failed"
        )

    return ledger_id


def decide_approval_request(
    connection,
    token,
    approval_request_id,
    action,
    reason,
):
    _validate_input(approval_request_id, action, reason)

    try:
        with _authorized_write(connection, token) as actor_id:
            _require_clean_schema_namespace(connection)
            verify_approval_schema(connection)

            actor = _authorize_current(
                connection,
                token,
                actor_id,
                approval_request_id,
                action,
                reason,
            )

            debit = None

            if action == "APPROVED":
                debit = _load_leave_debit(
                    connection,
                    approval_request_id,
                )

            decision_id = str(uuid4())

            cursor = connection.execute(
                '''
                INSERT INTO main.ax_approval_decisions (
                    id,
                    approval_request_id,
                    actor_id,
                    decision,
                    reason
                )
                SELECT ?,r.id,?,?,?
                FROM main.ax_approval_requests AS r
                WHERE r.id=?
                  AND NOT EXISTS (
                      SELECT 1
                      FROM main.ax_approval_decisions AS d
                      WHERE d.approval_request_id=r.id
                  )
                ''',
                (
                    decision_id,
                    actor_id,
                    action,
                    reason,
                    approval_request_id,
                ),
            )

            if cursor.rowcount != 1:
                raise ApprovalConflict(
                    "Decision state changed"
                )

            if action == "APPROVED":
                _insert_leave_debit(
                    connection,
                    actor_id,
                    debit,
                    reason,
                )

            event_id = log_event(
                connection,
                actor=actor,
                module="operations",
                action="APPROVAL_" + action,
                result="success",
                target_type="approval_request",
                target_id=approval_request_id,
                details="Approval decision recorded",
            )

            audit = connection.execute(
                "SELECT user_id,result "
                "FROM main.audit_logs WHERE event_id=?",
                (event_id,),
            ).fetchone()

            if (
                audit is None
                or audit[0] != actor_id
                or audit[1] != "success"
            ):
                raise ApprovalUnavailable(
                    "Audit identity verification failed"
                )

        return decision_id

    except HTTPException:
        raise ApprovalDenied(
            "Session authorization denied"
        ) from None

    except DepartmentAssociationError:
        raise ApprovalDenied(
            "Effective department required"
        ) from None

    except sqlite3.IntegrityError as exc:
        raise ApprovalConflict(
            "Decision integrity constraint"
        ) from exc

    except (
        ApprovalGrantError,
        ApprovalSchemaError,
        OperationsSchemaError,
        ValueError,
        sqlite3.Error,
    ) as exc:
        raise ApprovalUnavailable(
            "Approval transaction unavailable"
        ) from exc
