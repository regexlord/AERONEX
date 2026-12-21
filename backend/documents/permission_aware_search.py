"""Permission-aware candidate search.

Authorization is evaluated before metadata projection,
query matching, result counting and pagination.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import unicodedata

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
    require_context,
    valid_record_id,
    VALID_KINDS,
)

MAX_QUERY_LENGTH = 256
MAX_PAGE_SIZE = 100
MAX_OFFSET = 1_000_000
BATCH_SIZE = 500

PUBLIC_FIELDS = (
    "id",
    "code",
    "title",
    "kind",
    "platform",
    "part",
    "restricted",
    "filename",
)


class SearchValidationError(ValueError):
    pass


class SearchIntegrityError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class SearchItem:
    record_id: int
    code: str
    title: str
    kind: str
    platform: str | None
    part: str | None
    restricted: int | None
    filename: str | None


@dataclass(frozen=True, slots=True)
class SearchPage:
    items: tuple
    total: int
    offset: int
    limit: int
    has_more: bool


def validate_query(query):
    if type(query) is not str:
        raise SearchValidationError("Invalid query")

    if len(query) > MAX_QUERY_LENGTH:
        raise SearchValidationError("Query too long")

    if any(
        unicodedata.category(ch).startswith("C")
        for ch in query
    ):
        raise SearchValidationError("Invalid query character")

    normalized = unicodedata.normalize(
        "NFKC", query
    ).strip().casefold()

    if len(normalized) > MAX_QUERY_LENGTH:
        raise SearchValidationError("Query too long")

    return normalized


def validate_pagination(offset, limit):
    if (
        type(offset) is not int
        or not 0 <= offset <= MAX_OFFSET
    ):
        raise SearchValidationError("Invalid offset")

    if (
        type(limit) is not int
        or not 1 <= limit <= MAX_PAGE_SIZE
    ):
        raise SearchValidationError("Invalid limit")


def validate_kind(kind):
    if kind is None:
        return

    if type(kind) is not str or kind not in VALID_KINDS:
        raise SearchValidationError("Invalid category")


def validate_required_text(value):
    if (
        type(value) is not str
        or not value.strip()
        or "\x00" in value
    ):
        raise SearchIntegrityError("Invalid record metadata")

    return value


def validate_optional_text(value):
    if value is None:
        return None

    if type(value) is not str or "\x00" in value:
        raise SearchIntegrityError("Invalid record metadata")

    return value


def validate_restricted(value):
    # Legacy nullable metadata is preserved.
    # This field is never used to authorize access.
    if value is None:
        return None

    if type(value) is not int or value not in (0, 1):
        raise SearchIntegrityError("Invalid restriction metadata")

    return value


def project_record(row):
    if len(row) != 8:
        raise SearchIntegrityError("Invalid metadata shape")

    (
        record_id,
        code,
        title,
        kind,
        platform,
        part,
        restricted,
        filename,
    ) = row

    if not valid_record_id(record_id):
        raise SearchIntegrityError("Invalid record identity")

    if type(kind) is not str or kind not in VALID_KINDS:
        raise SearchIntegrityError("Invalid record category")

    # Canonical metadata fast path.
    # All original field validations remain mandatory.
    if (
        type(code) is str
        and code.strip()
        and "\x00" not in code
        and type(title) is str
        and title.strip()
        and "\x00" not in title
        and (
            platform is None
            or (
                type(platform) is str
                and "\x00" not in platform
            )
        )
        and (
            part is None
            or (
                type(part) is str
                and "\x00" not in part
            )
        )
        and (
            restricted is None
            or (
                type(restricted) is int
                and restricted in (0, 1)
            )
        )
        and (
            filename is None
            or (
                type(filename) is str
                and "\x00" not in filename
            )
        )
    ):

        return SearchItem(
            record_id,
            code,
            title,
            kind,
            platform,
            part,
            restricted,
            filename,
        )

    return SearchItem(
        record_id,
        validate_required_text(code),
        validate_required_text(title),
        kind,
        validate_optional_text(platform),
        validate_optional_text(part),
        validate_restricted(restricted),
        validate_optional_text(filename),
    )


def normalize_text(value):
    if value is None:
        return ""

    return unicodedata.normalize(
        "NFKC", value
    ).casefold()


def matches_query(item, query):
    if not query:
        return True

    return any(
        query in normalize_text(value)
        for value in (
            item.code,
            item.title,
            item.platform,
            item.part,
        )
    )


def empty_page(offset, limit):
    return SearchPage(
        items=(),
        total=0,
        offset=offset,
        limit=limit,
        has_more=False,
    )


def search_records(
    connection,
    user_id,
    query="",
    *,
    kind=None,
    offset=0,
    limit=50,
    now=None,
):
    query = validate_query(query)
    validate_pagination(offset, limit)
    validate_kind(kind)

    try:
        require_context(connection)

        evaluated_at = (
            datetime.now(timezone.utc)
            if now is None
            else now
        )

        cursor = connection.execute(
            "SELECT id FROM main.records "
            "ORDER BY code,id"
        )

        total = 0
        items = []

        try:
            while True:
                batch = cursor.fetchmany(BATCH_SIZE)

                if not batch:
                    break

                identities = tuple(
                    row[0] for row in batch
                )

                if not all(
                    valid_record_id(value)
                    for value in identities
                ):
                    raise SearchIntegrityError(
                        "Invalid record identity"
                    )

                decisions = authorize_records_v9(
                    connection,
                    user_id,
                    identities,
                    now=evaluated_at,
                )

                if (
                    type(decisions) is not tuple
                    or len(decisions) != len(identities)
                    or any(
                        type(value) is not bool
                        for value in decisions
                    )
                ):
                    raise SearchIntegrityError(
                        "Invalid authorization result"
                    )

                allowed = tuple(
                    record_id
                    for record_id, decision in zip(
                        identities, decisions
                    )
                    if decision
                )

                if not allowed:
                    continue

                placeholders = ",".join(
                    "?" for _ in allowed
                )

                rows = connection.execute(
                    "SELECT id,code,title,kind,"
                    "platform,part,restricted,filename "
                    "FROM main.records WHERE id IN ("
                    + placeholders
                    + ") ORDER BY code,id",
                    allowed,
                ).fetchall()

                if tuple(
                    row[0] for row in rows
                ) != allowed:
                    raise SearchIntegrityError(
                        "Metadata identity mismatch"
                    )

                for row in rows:
                    item = project_record(row)

                    if kind is not None and item.kind != kind:
                        continue

                    if not matches_query(item, query):
                        continue

                    if (
                        total >= offset
                        and len(items) < limit
                    ):
                        items.append(item)

                    total += 1

        finally:
            cursor.close()

        return SearchPage(
            items=tuple(items),
            total=total,
            offset=offset,
            limit=limit,
            has_more=offset + len(items) < total,
        )

    except Exception:
        # No partial results or internal error details escape.
        return empty_page(offset, limit)
