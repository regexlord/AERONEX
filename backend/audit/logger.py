
import uuid
import json

from datetime import datetime, timezone
from contextlib import nullcontext

from backend.database.audit_integration_v5 import (
    audit_write_scope,
    schema_version,
)


VALID_RESULTS = {"success", "failed", "denied"}

SAFE_FIELDS = {
    "name",
    "full_name",
    "department",
    "role",
    "active",
    "code",
    "title",
    "kind",
    "platform",
    "part",
    "restricted",
    "scope",
    "target",
    "revision",
    "status"
}


def safe_snapshot(values):

    if values is None:
        return None

    clean = {}

    for key, value in values.items():

        if key not in SAFE_FIELDS:
            continue

        if value is None or isinstance(
            value, (str, int, float, bool)
        ):
            clean[key] = value

    return json.dumps(
        clean,
        ensure_ascii=False,
        sort_keys=True
    )


def log_event(
    connection,
    *,
    actor=None,
    module,
    action,
    result="success",
    target_type="",
    target_id="",
    old_value=None,
    new_value=None,
    details=""
):

    if result not in VALID_RESULTS:
        raise ValueError("Invalid audit result")

    user_id = None
    username = ""
    role = ""

    if actor is not None:

        username = actor["name"]
        role = actor["role"]

        row = connection.execute(
            "SELECT user_id FROM users WHERE name=?",
            (username,)
        ).fetchone()

        if row:
            user_id = row[0]

    event_id = str(uuid.uuid4())

    timestamp = datetime.now(
        timezone.utc
    ).isoformat(
        timespec="milliseconds"
    ).replace("+00:00", "Z")

    scope = (
        audit_write_scope(connection, event_id)
        if schema_version(connection) == 5
        else nullcontext(connection)
    )

    with scope:
        connection.execute("""
            INSERT INTO audit_logs (
                event_id,
                timestamp,
                user_id,
                username,
                role,
                module,
                action,
                target_type,
                target_id,
                old_value,
                new_value,
                result,
                details
            )
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            event_id,
            timestamp,
            user_id,
            username,
            role,
            module,
            action,
            target_type,
            str(target_id),
            safe_snapshot(old_value),
            safe_snapshot(new_value),
            result,
            details
        ))

    return event_id
