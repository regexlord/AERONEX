"""Session-bound permission mutations for the V5 candidate.

The caller supplies an idle, dedicated database connection.
Session identity is derived exclusively from the session token.
Database write intent precedes session coordination.
The session lock remains held through commit or rollback.
"""

from contextlib import ExitStack, contextmanager

from fastapi import HTTPException

from backend.authentication.sessions import session_manager
from backend.database.transactions import write_transaction

from backend.permissions.roles import is_admin, is_valid_role

from backend.permissions.departments import validate_identity

from backend.permissions.batch_authorization_v9 import (
    require_context,
)

from backend.permissions.audited_mutations import (
    grant_audited_permission as grant_permission_by_identity,
)

from backend.permissions.audited_mutations import (
    revoke_audited_permission as revoke_permission,
)

SESSION_BOUND_PERMISSION_VERSION = "1.1.0"


def resolve_current_actor(connection, token):

    require_context(connection)

    if type(token) is not str:
        raise HTTPException(401)

    session = session_manager.resolve(
        token, touch=False
    )

    if session is None:
        raise HTTPException(401)

    try:
        validate_identity(session.user_id)
    except ValueError:
        raise HTTPException(401) from None

    rows = connection.execute(
        "SELECT user_id,name,role,digest "
        "FROM main.users WHERE user_id=? LIMIT 2",
        (session.user_id,),
    ).fetchall()

    if len(rows) != 1:
        raise HTTPException(401)

    user_id, name, role, password_digest = rows[0]

    if (
        user_id != session.user_id
        or type(name) is not str
        or not name
        or type(password_digest) is not str
        or not password_digest
        or password_digest == "!disabled"
    ):
        raise HTTPException(401)

    if not is_valid_role(role):
        raise HTTPException(403)

    confirmed = session_manager.resolve(
        token, touch=False
    )

    if (
        confirmed is None
        or confirmed.user_id != user_id
        or confirmed.created_at != session.created_at
    ):
        raise HTTPException(401)

    return {
        "user_id": user_id,
        "name": name,
        "role": role,
    }


def resolve_current_admin(connection, token):

    actor = resolve_current_actor(
        connection, token
    )

    if not is_admin(actor["role"]):
        raise HTTPException(403)

    return actor


@contextmanager
def _authorized_write(connection, token):

    if connection is None:
        raise ValueError("Dedicated connection required")

    if connection.in_transaction:
        raise RuntimeError("Idle connection required")

    with ExitStack() as guard:

        with write_transaction(connection):

            guard.enter_context(
                session_manager.coordination()
            )

            actor = resolve_current_admin(
                connection, token
            )

            yield actor["user_id"]

            confirmed = resolve_current_admin(
                connection, token
            )

            if confirmed != actor:
                raise HTTPException(403)


def grant_session_permission(
    connection,
    token,
    subject_id,
    rule,
    *,
    reason,
    description="",
    expires_at=None,
):

    with _authorized_write(
        connection, token
    ) as actor_id:

        result = grant_permission_by_identity(
            connection,
            actor_id,
            subject_id,
            rule,
            reason=reason,
            description=description,
            expires_at=expires_at,
        )

    return result


def revoke_session_permission(
    connection,
    token,
    origin,
    permission_id,
    *,
    reason,
):

    with _authorized_write(
        connection, token
    ) as actor_id:

        result = revoke_permission(
            connection,
            actor_id,
            origin,
            permission_id,
            reason=reason,
        )

    return result
