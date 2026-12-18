
from fastapi import HTTPException

from backend.permissions.engine import (
    evaluate_record_access,
    matches_branch,
)

from backend.permissions.roles import (
    can_read_all_records,
    is_valid_role,
    requires_record_permission,
)


VALID_CATEGORIES = {
    "document",
    "catalog",
    "image",
    "aircraft",
    "component",
    "topic"
}


def get_user_id(connection, username):
    row = connection.execute(
        "SELECT user_id FROM users WHERE name=?",
        (username,)
    ).fetchone()

    if not row or not row[0]:
        raise HTTPException(401, "User identity not found")

    return row[0]



def resolve_actor_identity(connection, actor):
    """Resolve a trusted actor by immutable user ID.

    Never fall back to username-based lookup.
    """

    try:
        user_id = actor["user_id"]
        role = actor["role"]
    except (KeyError, IndexError, TypeError):
        raise HTTPException(
            401, "User identity not found"
        )

    if (
        type(user_id) is not str
        or not user_id.strip()
    ):
        raise HTTPException(
            401, "User identity not found"
        )

    row = connection.execute(
        "SELECT user_id, name, role FROM users "
        "WHERE user_id=? AND digest!='!disabled'",
        (user_id,)
    ).fetchone()

    if row is None:
        raise HTTPException(
            401, "User identity not found"
        )

    if not is_valid_role(role) or row["role"] != role:
        raise HTTPException(
            403, "User role changed"
        )

    return row["user_id"]


def load_permissions(connection, user_id):
    rows = connection.execute(
        "SELECT scope, target FROM user_permissions "
        "WHERE user_id=?",
        (user_id,)
    ).fetchall()

    return {
        (row["scope"], row["target"])
        for row in rows
    }




def can_access(user, record, permissions):
    return evaluate_record_access(
        user["role"], record, permissions
    )


def filter_records(connection, user, records):
    if can_read_all_records(user["role"]):
        resolve_actor_identity(connection, user)
        return list(records)

    if not requires_record_permission(user["role"]):
        return []

    user_id = resolve_actor_identity(
        connection, user
    )

    permissions = load_permissions(
        connection, user_id
    )

    return [
        record for record in records
        if can_access(user, record, permissions)
    ]


def require_record_access(connection, user, record):
    if can_read_all_records(user["role"]):
        resolve_actor_identity(connection, user)
        return

    if not requires_record_permission(user["role"]):
        raise HTTPException(404, "Record not found")

    user_id = resolve_actor_identity(
        connection, user
    )

    permissions = load_permissions(
        connection, user_id
    )

    if not can_access(user, record, permissions):
        raise HTTPException(404, "Record not found")
