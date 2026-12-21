"""Isolated approval debit guard candidate."""

import sqlite3

TRIGGER_NAME = "ax_approval_leave_debit_guard"
TRIGGER_SQL = "CREATE TRIGGER main.ax_approval_leave_debit_guard\r\nBEFORE INSERT ON ax_leave_ledger\r\nWHEN NEW.request_id IS NOT NULL\r\nAND EXISTS (\r\n    SELECT 1\r\n    FROM main.ax_approval_requests AS r\r\n    WHERE r.leave_request_id = NEW.request_id\r\n)\r\nAND NOT EXISTS (\r\n    SELECT 1\r\n    FROM main.ax_approval_requests AS r\r\n    JOIN main.ax_approval_decisions AS d\r\n      ON d.approval_request_id = r.id\r\n    WHERE r.leave_request_id = NEW.request_id\r\n      AND d.decision = 'APPROVED'\r\n      AND d.actor_id = NEW.actor_id\r\n)\r\nBEGIN\r\n    SELECT RAISE(ABORT, 'Approved leave decision required');\r\nEND"
TRIGGER_SQL_SHA256 = '81366a9b04a63f47411d5ef1fd15d20e810750f0bb044fd9cfd12c8108ea6941'


def _require_transaction(connection):
    if not connection.in_transaction:
        raise RuntimeError(
            "Approval debit guard requires active transaction"
        )


def _stored_sql(connection):
    row = connection.execute(
        """
        SELECT sql
        FROM main.sqlite_schema
        WHERE type = 'trigger'
          AND name = ?
        """,
        (TRIGGER_NAME,)
    ).fetchone()

    return None if row is None else row[0]


def _expected_sql():
    prefix = "CREATE TRIGGER main."

    if not TRIGGER_SQL.startswith(prefix):
        raise RuntimeError("Unexpected trigger SQL contract")

    return "CREATE TRIGGER " + TRIGGER_SQL[len(prefix):]


def verify_approval_debit_guard(connection):
    actual = _stored_sql(connection)

    if actual is None:
        raise RuntimeError("Approval debit guard missing")

    if actual != _expected_sql():
        raise RuntimeError("Approval debit guard definition mismatch")

    return True


def install_approval_debit_guard(connection):
    _require_transaction(connection)

    for name in (
        "ax_leave_ledger",
        "ax_approval_requests",
        "ax_approval_decisions"
    ):
        row = connection.execute(
            """
            SELECT type
            FROM main.sqlite_schema
            WHERE name = ?
            """,
            (name,)
        ).fetchone()

        if row is None or row[0] != "table":
            raise RuntimeError(
                "Approval debit guard dependency missing: " + name
            )

    if _stored_sql(connection) is None:
        connection.execute(TRIGGER_SQL)

    return verify_approval_debit_guard(connection)
