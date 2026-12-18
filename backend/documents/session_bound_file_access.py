"""Session-bound file opening for the V5 candidate."""

from contextlib import contextmanager, ExitStack

from fastapi import HTTPException

from backend.permissions.session_bound_reads import (
    _authorized_read,
)

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)

from backend.documents.secure_storage import (
    StorageAccessError,
    validate_stored_name,
)

from backend.documents.windows_secure_storage import (
    open_windows_storage_file,
)


SESSION_FILE_ACCESS_VERSION = "1.0.0"
MAX_RECORD_ID = 9223372036854775807


def valid_record_id(record_id):

    return (
        type(record_id) is int
        and 0 < record_id <= MAX_RECORD_ID
    )


@contextmanager
def open_session_record_file(
    connection,
    token,
    record_id,
    *,
    storage_root,
):

    if not valid_record_id(record_id):
        raise HTTPException(404)

    with ExitStack() as resources:

        def operation(user_id):

            decisions = authorize_records_v9(
                connection,
                user_id,
                (record_id,),
            )

            if (
                type(decisions) is not tuple
                or len(decisions) != 1
                or decisions[0] is not True
            ):
                raise HTTPException(404)

            rows = connection.execute(
                """
                SELECT stored, filename, kind
                FROM main.records
                WHERE id = ?
                LIMIT 2
                """,
                (record_id,),
            ).fetchall()

            if len(rows) != 1:
                raise HTTPException(404)

            stored, filename, kind = rows[0]

            if (
                kind == "topic"
                or type(filename) is not str
                or not filename.strip()
                or "\x00" in filename
            ):
                raise HTTPException(404)

            try:

                validate_stored_name(stored)

                stream = resources.enter_context(
                    open_windows_storage_file(
                        storage_root,
                        stored,
                    )
                )

            except StorageAccessError:

                raise HTTPException(404) from None

            return stream

        # Authorization, metadata lookup and physical opening
        # occur inside the existing authorized read boundary.
        # The handle is released if actor confirmation or
        # transaction completion fails.

        stream = _authorized_read(
            connection,
            token,
            operation,
        )

        yield stream
