"""Session-bound authorization reads for the V5 candidate."""

from contextlib import ExitStack

from fastapi import HTTPException

from backend.database.transactions import read_transaction

from backend.permissions import session_bound_permissions as sessions

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)

from backend.permissions.navigation import build_navigation


SESSION_BOUND_READ_VERSION = "1.0.0"


def _authorized_read(connection, token, operation):

    if connection is None:
        raise ValueError("Dedicated connection required")

    if connection.in_transaction:
        raise RuntimeError("Idle connection required")

    with ExitStack() as guard:

        with read_transaction(connection):

            guard.enter_context(
                sessions.session_manager.coordination()
            )

            actor = sessions.resolve_current_actor(
                connection, token
            )

            result = operation(actor["user_id"])

            confirmed = sessions.resolve_current_actor(
                connection, token
            )

            if confirmed != actor:
                raise HTTPException(403)

    return result


def authorize_session_records(
    connection,
    token,
    record_ids,
):

    return _authorized_read(
        connection,
        token,
        lambda user_id: authorize_records_v9(
            connection,
            user_id,
            record_ids,
        ),
    )


def build_session_navigation(
    connection,
    token,
):

    return _authorized_read(
        connection,
        token,
        lambda user_id: build_navigation(
            connection,
            user_id,
        ),
    )
