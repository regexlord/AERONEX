"""Session-bound search and protected hierarchical navigation."""

from dataclasses import dataclass
from datetime import datetime, timezone

from backend.documents.permission_aware_search import (
    SearchPage,
    search_records,
    validate_query,
    validate_kind,
    validate_pagination,
)

from backend.permissions.navigation import (
    NavigationEntry,
    NavigationVisibility,
    build_navigation,
)

from backend.permissions.session_bound_reads import (
    _authorized_read,
)

from backend.permissions.batch_authorization_v9 import (
    require_context,
    valid_record_id,
)

from backend.permissions.branch_attributes import (
    CODE_PATTERN,
)

NAVIGATION_SEARCH_VERSION = "1.0.0"


@dataclass(frozen=True, slots=True)
class ProtectedNavigationItem:

    record_id: int
    code: str
    visibility: str


@dataclass(frozen=True, slots=True)
class SearchNavigationResult:

    search: SearchPage
    navigation: tuple


def project_navigation(entries):

    if type(entries) is not tuple:
        raise ValueError("Invalid navigation result")

    projected = []
    seen_ids = set()
    seen_codes = set()

    for entry in entries:

        if type(entry) is not NavigationEntry:
            raise ValueError("Invalid navigation entry")

        if not valid_record_id(entry.record_id):
            raise ValueError("Invalid navigation identity")

        if (
            type(entry.code) is not str
            or len(entry.code) > 512
            or not CODE_PATTERN.fullmatch(entry.code)
        ):
            raise ValueError("Invalid navigation code")

        if entry.visibility not in (
            NavigationVisibility.FULL_ACCESS,
            NavigationVisibility.NAVIGATION_ONLY,
        ):
            raise ValueError("Invalid navigation visibility")

        if (
            entry.record_id in seen_ids
            or entry.code in seen_codes
        ):
            raise ValueError("Duplicate navigation entry")

        seen_ids.add(entry.record_id)
        seen_codes.add(entry.code)

        projected.append(
            ProtectedNavigationItem(
                record_id=entry.record_id,
                code=entry.code,
                visibility=entry.visibility.value,
            )
        )

    return tuple(projected)


def protected_navigation(
    connection,
    user_id,
    *,
    now=None,
):
    """Return only topic identities, codes and visibility."""

    try:
        require_context(connection)

        evaluated_at = (
            datetime.now(timezone.utc)
            if now is None
            else now
        )

        entries = build_navigation(
            connection,
            user_id,
            now=evaluated_at,
        )

        return project_navigation(entries)

    except Exception:
        return ()


def search_session_records(
    connection,
    token,
    query="",
    *,
    kind=None,
    offset=0,
    limit=50,
):
    """Execute search inside an authenticated read snapshot."""

    validate_query(query)
    validate_kind(kind)
    validate_pagination(offset, limit)

    def operation(user_id):

        return search_records(
            connection,
            user_id,
            query,
            kind=kind,
            offset=offset,
            limit=limit,
            now=datetime.now(timezone.utc),
        )

    return _authorized_read(
        connection,
        token,
        operation,
    )


def session_navigation(connection, token):

    return _authorized_read(
        connection,
        token,
        lambda user_id: protected_navigation(
            connection,
            user_id,
            now=datetime.now(timezone.utc),
        ),
    )


def search_with_navigation(
    connection,
    user_id,
    query="",
    *,
    kind=None,
    offset=0,
    limit=50,
    now=None,
):
    """Build independent search and navigation projections.

    Both projections use the same caller-owned snapshot
    and permission evaluation timestamp.
    Navigation-only entries never become search records.
    """

    validate_query(query)
    validate_kind(kind)
    validate_pagination(offset, limit)

    require_context(connection)

    evaluated_at = (
        datetime.now(timezone.utc)
        if now is None
        else now
    )

    page = search_records(
        connection,
        user_id,
        query,
        kind=kind,
        offset=offset,
        limit=limit,
        now=evaluated_at,
    )

    navigation = protected_navigation(
        connection,
        user_id,
        now=evaluated_at,
    )

    return SearchNavigationResult(
        search=page,
        navigation=navigation,
    )


def session_search_with_navigation(
    connection,
    token,
    query="",
    *,
    kind=None,
    offset=0,
    limit=50,
):
    """Authenticate once for both protected projections."""

    validate_query(query)
    validate_kind(kind)
    validate_pagination(offset, limit)

    return _authorized_read(
        connection,
        token,
        lambda user_id: search_with_navigation(
            connection,
            user_id,
            query,
            kind=kind,
            offset=offset,
            limit=limit,
            now=datetime.now(timezone.utc),
        ),
    )
