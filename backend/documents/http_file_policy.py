"""Secure HTTP metadata policy for authorized candidate files."""

import unicodedata

from dataclasses import dataclass
from pathlib import PurePosixPath
from types import MappingProxyType
from urllib.parse import quote

from backend.documents.secure_storage import (
    validate_stored_name,
    StorageAccessError,
    MAX_FILE_SIZE,
)

HTTP_FILE_POLICY_VERSION = "1.0.0"

MIME_TYPES = MappingProxyType({
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".xml": "application/xml",
    ".txt": "text/plain",
    ".docx": (
        "application/vnd.openxmlformats-officedocument"
        ".wordprocessingml.document"
    ),
    ".xlsx": (
        "application/vnd.openxmlformats-officedocument"
        ".spreadsheetml.sheet"
    ),
})

INLINE_EXTENSIONS = frozenset({
    ".pdf", ".png", ".jpg", ".jpeg", ".webp",
})

VALID_MODES = frozenset({"preview", "download"})

VALID_KINDS = frozenset({
    "document", "catalog", "image",
    "aircraft", "component",
})

WINDOWS_RESERVED = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
    "COM\u00b9", "COM\u00b2", "COM\u00b3",
    "LPT\u00b9", "LPT\u00b2", "LPT\u00b3",
})

class FilePolicyError(RuntimeError):
    """Unsafe file response metadata."""

def validated_extension(stored_name):
    try:
        validate_stored_name(stored_name)
    except StorageAccessError:
        raise FilePolicyError("File unavailable") from None

    extension = PurePosixPath(stored_name).suffix

    if extension not in MIME_TYPES:
        raise FilePolicyError("File unavailable")

    return extension

def validate_filename(filename, extension):
    if type(filename) is not str:
        raise FilePolicyError("Invalid filename")

    if not filename or filename != filename.strip():
        raise FilePolicyError("Invalid filename")

    if len(filename) > 255:
        raise FilePolicyError("Invalid filename")

    if filename.endswith((".", " ")):
        raise FilePolicyError("Invalid filename")

    if any(
        unicodedata.category(character).startswith("C")
        or character in '/\\:*?"<>|'
        for character in filename
    ):
        raise FilePolicyError("Invalid filename")

    if len(filename.encode("utf-8")) > 1020:
        raise FilePolicyError("Invalid filename")

    stem = filename.split(".", 1)[0].rstrip().upper()

    if stem in WINDOWS_RESERVED:
        raise FilePolicyError("Invalid filename")

    if PurePosixPath(filename).suffix.lower() != extension:
        raise FilePolicyError("Filename extension mismatch")

    return filename

def validate_mode(mode):
    if type(mode) is not str or mode not in VALID_MODES:
        raise FilePolicyError("Invalid response mode")

    return mode

def validate_size(size):
    if type(size) is not int or not 0 <= size <= MAX_FILE_SIZE:
        raise FilePolicyError("Invalid file size")

    return size

def content_disposition(filename, extension, mode):
    validate_mode(mode)
    validate_filename(filename, extension)

    disposition = (
        "inline"
        if mode == "preview" and extension in INLINE_EXTENSIONS
        else "attachment"
    )

    fallback = "document" + extension

    encoded = quote(
        filename,
        safe="",
        encoding="utf-8",
        errors="strict",
    )

    return (
        f'{disposition}; filename="{fallback}"; '
        f"filename*=UTF-8''{encoded}"
    )

@dataclass(frozen=True, slots=True)
class FileResponsePolicy:
    media_type: str
    headers: tuple

    def as_headers(self):
        return dict(self.headers)

def build_file_response_policy(
    stored_name,
    filename,
    size,
    *,
    mode,
):
    extension = validated_extension(stored_name)

    validate_mode(mode)
    validate_filename(filename, extension)
    validate_size(size)

    headers = (
        ("Content-Disposition", content_disposition(
            filename, extension, mode
        )),
        ("Content-Length", str(size)),
        ("Cache-Control", "private, no-store, max-age=0"),
        ("Pragma", "no-cache"),
        ("Expires", "0"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("X-Frame-Options", "SAMEORIGIN"),
        ("Accept-Ranges", "none"),
    )

    for name, value in headers:
        if not name.isascii() or not value.isascii():
            raise FilePolicyError("Invalid response header")

        if any(ord(character) < 32 or ord(character) == 127
               for character in value):
            raise FilePolicyError("Invalid response header")

    return FileResponsePolicy(
        media_type=MIME_TYPES[extension],
        headers=headers,
    )

def require_unique_file_binding(
    connection,
    record_id,
    stored_name,
):
    """Validate ownership inside an existing authorized transaction."""

    if (
        type(record_id) is not int
        or not 0 < record_id <= 9223372036854775807
    ):
        raise FilePolicyError("File unavailable")

    validated_extension(stored_name)

    if connection is None or not connection.in_transaction:
        raise FilePolicyError("Active transaction required")

    try:
        foreign_keys = connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()

        if foreign_keys is None or foreign_keys[0] != 1:
            raise FilePolicyError("Unsafe database context")

        rows = connection.execute(
            """
            SELECT id, stored, filename, kind
            FROM main.records
            WHERE stored COLLATE NOCASE = ?
            LIMIT 2
            """,
            (stored_name,),
        ).fetchall()

        if len(rows) != 1:
            raise FilePolicyError("File unavailable")

        found_id, found_stored, filename, kind = rows[0]

        if (
            found_id != record_id
            or found_stored != stored_name
            or type(kind) is not str
            or kind not in VALID_KINDS
        ):
            raise FilePolicyError("File unavailable")

        # The S1000D media table shares the stored-name namespace
        # until a separate storage boundary is established.
        media = connection.execute(
            """
            SELECT 1
            FROM main.s1000d_media
            WHERE stored COLLATE NOCASE = ?
            LIMIT 1
            """,
            (stored_name,),
        ).fetchone()

        if media is not None:
            raise FilePolicyError("File unavailable")

        validate_filename(
            filename,
            validated_extension(stored_name),
        )

        return filename

    except FilePolicyError:
        raise

    except Exception:
        raise FilePolicyError("File unavailable") from None
