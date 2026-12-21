"""Transaction-bound HTTP delivery for candidate document files."""

import os

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
from pathlib import PurePosixPath

from fastapi import HTTPException

from backend.permissions.session_bound_reads import (
    _authorized_read,
)

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)

from backend.documents.session_bound_file_access import (
    valid_record_id,
)

from backend.documents.secure_storage import (
    StorageAccessError,
    validate_stored_name,
    inspect_file,
)

from backend.documents.windows_secure_storage import (
    open_windows_storage_file,
)

from backend.documents.http_file_policy import (
    FilePolicyError,
    FileResponsePolicy,
    require_unique_file_binding,
    build_file_response_policy,
    validate_mode,
    INLINE_EXTENSIONS,
)

HTTP_DELIVERY_VERSION = "1.0.0"
CHUNK_SIZE = 64 * 1024


@dataclass(frozen=True, slots=True)
class AuthorizedFileDelivery:
    stream: object
    policy: FileResponsePolicy
    size: int

    def iter_chunks(self):
        remaining = self.size

        while remaining:
            chunk = self.stream.read(
                min(CHUNK_SIZE, remaining)
            )

            if (
                type(chunk) is not bytes
                or not chunk
                or len(chunk) > remaining
            ):
                raise StorageAccessError(
                    "File transfer interrupted"
                )

            remaining -= len(chunk)
            yield chunk

        if self.stream.read(1):
            raise StorageAccessError(
                "Unexpected file length"
            )


def matches_preview_signature(extension, prefix):
    """Minimal signature screening, not full content validation."""

    if type(prefix) is not bytes:
        return False

    if extension == ".pdf":
        return prefix.startswith(b"%PDF-")

    if extension == ".png":
        return prefix.startswith(
            b"\x89PNG\r\n\x1a\n"
        )

    if extension in (".jpg", ".jpeg"):
        return prefix.startswith(b"\xff\xd8\xff")

    if extension == ".webp":
        return (
            len(prefix) >= 12
            and prefix[:4] == b"RIFF"
            and prefix[8:12] == b"WEBP"
        )

    return False


def screen_preview_content(stream, stored_name, mode):
    extension = PurePosixPath(stored_name).suffix

    if mode != "preview":
        return

    if extension not in INLINE_EXTENSIONS:
        return

    prefix = stream.read(16)
    stream.seek(0)

    if not matches_preview_signature(extension, prefix):
        raise FilePolicyError("File unavailable")



def authorize_foundation_file(connection, user_id, record_id):
    from backend.database.unified_migration_v5 import schema_state
    from backend.permissions.access import require_record_access

    try:
        state = schema_state(connection)
    except Exception:
        raise HTTPException(404) from None

    if state == "UNIFIED_V5":
        return authorize_records_v9(
            connection, user_id, (record_id,)
        )

    if state not in ("V4", "AUDIT_ONLY_V5"):
        raise HTTPException(404)

    actor = connection.execute(
        "SELECT user_id,name,role FROM main.users "
        "WHERE user_id=? AND digest!='!disabled'",
        (user_id,),
    ).fetchone()

    record = connection.execute(
        "SELECT * FROM main.records WHERE id=?",
        (record_id,),
    ).fetchone()

    if actor is None or record is None:
        raise HTTPException(404)

    try:
        require_record_access(connection, actor, record)
    except HTTPException:
        raise HTTPException(404) from None

    return (True,)


@contextmanager
def open_authorized_http_file(
    connection,
    token,
    record_id,
    *,
    storage_root,
    mode,
):
    """Authorize and open one file within the same read boundary."""

    if not valid_record_id(record_id):
        raise HTTPException(404)

    try:
        validate_mode(mode)
    except FilePolicyError:
        raise HTTPException(400) from None

    with ExitStack() as resources:

        def operation(user_id):
            decisions = authorize_foundation_file(
                connection,
                user_id,
                record_id,
            )

            if (
                type(decisions) is not tuple
                or len(decisions) != 1
                or decisions[0] is not True
            ):
                raise HTTPException(404)

            rows = connection.execute(
                """
                SELECT stored
                FROM main.records
                WHERE id=?
                LIMIT 2
                """,
                (record_id,),
            ).fetchall()

            if len(rows) != 1:
                raise HTTPException(404)

            stored_name = rows[0][0]

            try:
                validate_stored_name(stored_name)

                filename = require_unique_file_binding(
                    connection,
                    record_id,
                    stored_name,
                )

                stream = resources.enter_context(
                    open_windows_storage_file(
                        storage_root,
                        stored_name,
                    )
                )

                info = os.fstat(stream.fileno())
                inspect_file(info)

                screen_preview_content(
                    stream,
                    stored_name,
                    mode,
                )

                policy = build_file_response_policy(
                    stored_name,
                    filename,
                    info.st_size,
                    mode=mode,
                )

                return AuthorizedFileDelivery(
                    stream=stream,
                    policy=policy,
                    size=info.st_size,
                )

            except (
                StorageAccessError,
                FilePolicyError,
                OSError,
            ):
                raise HTTPException(404) from None

        delivery = _authorized_read(
            connection,
            token,
            operation,
        )

        yield delivery
