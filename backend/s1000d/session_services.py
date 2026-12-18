'''Session-bound S1000D administrative read services.

Until resource-level S1000D permissions are integrated,
these services deliberately expose data only to administrators.
'''

from contextlib import ExitStack

from fastapi import HTTPException

from backend.database.transactions import read_transaction
from backend.permissions import session_bound_permissions as sessions

from backend.s1000d import repository
from backend.s1000d import revision
from backend.s1000d import validation_history
from backend.s1000d import validation_freshness


SESSION_SERVICE_VERSION = "1.0.0"


def _admin_read(connection, token, operation):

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

            if actor["role"] != "01":
                raise HTTPException(403)

            result = operation(actor)

            confirmed = sessions.resolve_current_actor(
                connection, token
            )

            if confirmed != actor:
                raise HTTPException(403)

    return result


def list_session_modules(connection, token):

    return _admin_read(
        connection,
        token,
        lambda actor: repository.list_modules(connection),
    )


def list_session_revisions(connection, token, module_id):

    return _admin_read(
        connection,
        token,
        lambda actor: repository.list_revisions(
            connection, module_id
        ),
    )


def get_session_revision(connection, token, revision_id):

    return _admin_read(
        connection,
        token,
        lambda actor: revision.get_revision(
            connection, revision_id
        ),
    )


def get_session_revision_xml(connection, token, revision_id):

    return _admin_read(
        connection,
        token,
        lambda actor: repository.get_revision_xml(
            connection, revision_id
        ),
    )
