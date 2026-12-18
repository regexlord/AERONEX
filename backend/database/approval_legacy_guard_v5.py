"""Persistent approval ledger protection."""

TRIGGER_NAME = 'ax_approval_unbound_debit_guard'
TRIGGER_SQL = "CREATE TRIGGER main.ax_approval_unbound_debit_guard\nBEFORE INSERT ON ax_leave_ledger\nWHEN NEW.minutes_delta < 0\nAND NOT EXISTS (\n    SELECT 1\n    FROM main.ax_approval_requests AS r\n    JOIN main.ax_approval_decisions AS d\n      ON d.approval_request_id = r.id\n    WHERE r.leave_request_id = NEW.request_id\n      AND d.decision = 'APPROVED'\n      AND d.actor_id = NEW.actor_id\n)\nBEGIN\n    SELECT RAISE(ABORT, 'Approved request required for debit');\nEND\n;"


def _canonical(sql):
    sql = sql.strip().rstrip(";").strip()
    if sql.startswith("CREATE TRIGGER main."):
        sql = sql.replace(
            "CREATE TRIGGER main.",
            "CREATE TRIGGER ",
            1
        )
    return sql


def _require_transaction(connection):
    if not connection.in_transaction:
        raise RuntimeError(
            "Active caller transaction required"
        )


def verify_approval_legacy_guard(connection):
    _require_transaction(connection)

    rows = connection.execute(
        "SELECT sql FROM main.sqlite_master "
        "WHERE type = 'trigger' AND name = ?",
        (TRIGGER_NAME,)
    ).fetchall()

    if (
        len(rows) != 1
        or not rows[0][0]
        or _canonical(rows[0][0]) != _canonical(TRIGGER_SQL)
    ):
        raise RuntimeError(
            "Approval legacy guard definition mismatch"
        )

    return True


def install_approval_legacy_guard(connection):
    _require_transaction(connection)

    existing = connection.execute(
        "SELECT 1 FROM main.sqlite_master "
        "WHERE type = 'trigger' AND name = ?",
        (TRIGGER_NAME,)
    ).fetchone()

    if existing is None:
        connection.execute(TRIGGER_SQL)

    return verify_approval_legacy_guard(connection)
