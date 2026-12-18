"""Atomic search and navigation using a shared authorization snapshot."""

import json
import unicodedata
from operator import itemgetter

from datetime import datetime, timezone

from fastapi import HTTPException

from backend.permissions import batch_authorization_v9 as engine

from backend.permissions.strict_search_projection import (
    prepare_strict_projection,
    authorize_strict_projection,
    prepare_strict_permission_indexes,
)

from backend.permissions.branch_identity import (
    resolve_branch_identity,
)

from backend.permissions.branch_attributes import (
    CODE_PATTERN,
)

from backend.permissions.session_bound_reads import (
    _authorized_read,
)

from backend.documents.permission_aware_search import (
    SearchPage,
    project_record,
    validate_query,
    validate_kind,
    validate_pagination,
)

from backend.documents.protected_search_navigation import (
    ProtectedNavigationItem,
    SearchNavigationResult,
)

ATOMIC_SEARCH_VERSION = "1.3.0"
METADATA_BATCH_SIZE = 500
METADATA_BULK_MIN = METADATA_BATCH_SIZE * 8
METADATA_BULK_BATCH_SIZE = 4000
METADATA_ORDERED_JOIN_MIN = METADATA_BULK_BATCH_SIZE * 2
COMPACT_PROJECTION_MIN = METADATA_BULK_MIN


class AtomicSearchError(RuntimeError):
    """A protected search snapshot could not be completed."""


def normalize_field(value):

    if value is None:
        return ""

    if type(value) is not str:
        raise AtomicSearchError("Invalid search metadata")

    # NFKC is the identity for ASCII, including ASCII controls.
    # The exact str type and all non-ASCII behavior remain checked.
    if value.isascii():
        return value.casefold()
    return unicodedata.normalize(
        "NFKC",
        value,
    ).casefold()


def matches_query(item, normalized_query):

    if not normalized_query:
        return True

    return (
        normalized_query in (
            field.casefold()
            if type(field := item.code) is str
            and field.isascii()
            else normalize_field(field)
        )
        or normalized_query in (
            field.casefold()
            if type(field := item.title) is str
            and field.isascii()
            else normalize_field(field)
        )
        or normalized_query in (
            field.casefold()
            if type(field := item.platform) is str
            and field.isascii()
            else normalize_field(field)
        )
        or normalized_query in (
            field.casefold()
            if type(field := item.part) is str
            and field.isascii()
            else normalize_field(field)
        )
    )


def ancestor_codes(code):

    if (
        type(code) is not str
        or len(code) > 512
        or not CODE_PATTERN.fullmatch(code)
    ):
        raise AtomicSearchError("Invalid hierarchy")

    parts = code.split("-")

    return tuple(
        "-".join(parts[:index])
        for index in range(1, len(parts) + 1)
    )


def resolve_topic(connection, code, cache):

    if code not in cache:

        identity = resolve_branch_identity(
            connection,
            code,
        )

        if identity.code != code:
            raise AtomicSearchError(
                "Invalid topic identity"
            )

        if not engine.valid_record_id(
            identity.record_id
        ):
            raise AtomicSearchError(
                "Invalid topic identity"
            )

        cache[code] = identity.record_id

    return cache[code]



def load_authorized_metadata(connection, record_ids):
    """Read metadata only for previously authorized identities."""

    engine.require_context(connection)

    if type(record_ids) is not tuple:
        raise AtomicSearchError("Invalid metadata identities")

    if any(
        not engine.valid_record_id(record_id)
        for record_id in record_ids
    ):
        raise AtomicSearchError("Invalid metadata identity")

    if len(set(record_ids)) != len(record_ids):
        raise AtomicSearchError("Duplicate metadata identity")

    use_bulk = False

    if len(record_ids) >= METADATA_BULK_MIN:

        from backend.database.provider import sqlite3

        try:

            probe = connection.execute(
                "SELECT value FROM json_each(?)",
                ("[1]",),
            ).fetchall()

        except sqlite3.OperationalError as error:

            if "no such table: json_each" not in str(error).lower():
                raise

        else:

            if (
                len(probe) != 1
                or type(probe[0][0]) is not int
                or probe[0][0] != 1
            ):

                raise AtomicSearchError(
                    "Invalid metadata query capability"
                )

            use_bulk = True

    batch_size = (
        METADATA_BULK_BATCH_SIZE
        if use_bulk
        else METADATA_BATCH_SIZE
    )

    for offset in range(
        0, len(record_ids), batch_size
    ):

        batch = record_ids[
            offset:offset + batch_size
        ]

        if use_bulk and len(record_ids) >= METADATA_ORDERED_JOIN_MIN:

            # Indexed lookups driven only by authorized IDs.
            # Verify the actual returned order before using it.
            rows = connection.execute(
                "SELECT r.id,r.code,r.title,r.kind,"
                "r.platform,r.part,r.restricted,r.filename "
                "FROM json_each(?) AS requested "
                "CROSS JOIN main.records AS r ON r.id=requested.value",
                (json.dumps(batch, separators=(",", ":")),),
            ).fetchall()

            if len(rows) == len(batch) and all(
                len(row) == 8
                and type(row[0]) is int
                and row[0] == record_id
                for record_id, row in zip(batch, rows)
            ):
                yield from zip(batch, rows)
                continue

            # Unordered results retain the original complete
            # metadata coverage and duplicate checks.

        elif use_bulk:

            # The JSON argument contains only previously
            # authorized and explicitly validated integer IDs.

            rows = connection.execute(
                "SELECT id,code,title,kind,"
                "platform,part,restricted,filename "
                "FROM main.records WHERE id IN "
                "(SELECT value FROM json_each(?))",
                (
                    json.dumps(
                        batch,
                        separators=(",", ":"),
                    ),
                ),
            ).fetchall()

        else:

            placeholders = ",".join(
                "?" for _ in batch
            )

            rows = connection.execute(
                "SELECT id,code,title,kind,"
                "platform,part,restricted,filename "
                "FROM main.records WHERE id IN ("
                + placeholders + ")",
                batch,
            ).fetchall()

        expected = set(batch)

        metadata_by_id = {}

        for row in rows:
            if len(row) != 8:
                raise AtomicSearchError(
                    "Invalid metadata shape"
                )

            record_id = row[0]

            if (
                not engine.valid_record_id(record_id)
                or record_id not in expected
                or record_id in metadata_by_id
            ):
                raise AtomicSearchError(
                    "Invalid metadata identity"
                )

            metadata_by_id[record_id] = row

        if metadata_by_id.keys() != expected:
            raise AtomicSearchError(
                "Incomplete authorized metadata"
            )

        for record_id in batch:
            yield record_id, metadata_by_id[record_id]


def atomic_search_with_navigation(
    connection,
    user_id,
    query="",
    *,
    kind=None,
    offset=0,
    limit=50,
    now=None,
    _full_list=False,
    _navigation_delta=False,
):
    """Return both projections or raise a sanitized error.

    The caller owns the read transaction.
    Permission rules are loaded once per invocation.
    No partially constructed result is returned.
    """

    normalized_query = validate_query(query)

    validate_kind(kind)
    validate_pagination(offset, limit)

    if type(_full_list) is not bool or type(_navigation_delta) is not bool:
        raise ValueError("Invalid list mode")
    if _navigation_delta and not _full_list:
        raise ValueError("Navigation delta requires full list mode")

    if _full_list and (offset != 0 or limit != 100):
        raise ValueError("Invalid full list parameters")

    try:

        engine.require_context(connection)

        evaluated_at = (
            datetime.now(timezone.utc)
            if now is None
            else now
        )

        loaded = engine.load_effective_permission_rules_v9(
            connection,
            user_id,
            now=evaluated_at,
        )

        allow, deny = engine.build_permission_index(
            loaded
        )

        if loaded.role not in ("01", "02", "03"):
            raise AtomicSearchError("Invalid role")

        # Every request still loads and validates its own
        # effective permissions. No cross-request cache.
        if (
            _navigation_delta
            and loaded.role == "03"
        ):

            allow, deny = prepare_strict_permission_indexes(
                allow,
                deny,
            )

        projection_rows = connection.execute(
            "SELECT id,kind,code "
            "FROM main.records ORDER BY code,id"
        ).fetchall()

        if _navigation_delta and len(projection_rows) >= COMPACT_PROJECTION_MIN:

            # Once the iterator is consumed, release the
            # original projection list before later SQL scans.

            projection_iterator = iter(projection_rows)

            del projection_rows

            projections, branches, ancestors = prepare_strict_projection(
                connection, projection_iterator, _compact=True
            )

            del projection_iterator

            topic_cache = branches

        else:

            projections, branches, ancestors = prepare_strict_projection(
                connection, projection_rows
            )

            topic_cache = {
                code: identity.record_id
                for code, identity in branches.items()
            }

            del projection_rows

        # Branch identities have been copied or compacted.
        del branches
        full_topics = set()
        visible_topics = {}

        page_items = []
        needed_topics = set()
        total = 0

        authorized_ids = []

        for record_id, projection in projections.items():

            if not engine.valid_record_id(record_id):

                raise AtomicSearchError(
                    "Invalid record identity"
                )


            if projection is None:
                raise AtomicSearchError(
                    "Missing record projection"
                )

            allowed = authorize_strict_projection(
                loaded.role,
                projection,
                ancestors[projection[2]],
                allow,
                deny,
            )

            if type(allowed) is not bool:

                raise AtomicSearchError(
                    "Invalid authorization decision"
                )

            if not allowed:
                continue

            authorized_ids.append(record_id)

        authorized_ids = tuple(authorized_ids)

        flat_topic_delta = _navigation_delta and all(
            projection[1] == "topic" and "-" not in projection[2]
            for projection in projections.values()
        )

        # A mixed hierarchy can use a compact reverse map
        # without building duplicate per-record navigation entries.
        # Conflicting branch identities must still fail closed.

        delta_topics = None

        if _navigation_delta and not flat_topic_delta:

            delta_topics = {
                record_id: code
                for code, record_id in topic_cache.items()
            }

            if len(delta_topics) != len(topic_cache):
                raise AtomicSearchError("Conflicting topic identity")

        for record_id, metadata in load_authorized_metadata(
            connection, authorized_ids
        ):
            projection = projections[record_id]

            item = project_record(metadata)

            if item.record_id != record_id:

                raise AtomicSearchError(
                    "Record identity mismatch"
                )

            if (
                item.code != projection[2]
                or item.kind != projection[1]
            ):
                raise AtomicSearchError(
                    "Record projection mismatch"
                )

            if flat_topic_delta:

                # Every flat topic represents its sole ancestor.
                # Preserve projection and topic identity checks.
                if (
                    ancestors[item.code] != (item.code,)
                    or topic_cache[item.code] != record_id
                ):
                    raise AtomicSearchError("Invalid flat topic identity")

            elif (
                delta_topics is not None
                and item.kind == "topic"
                and ancestors[item.code] == (item.code,)
            ):

                if topic_cache[item.code] != record_id:
                    raise AtomicSearchError("Topic identity mismatch")

                full_topics.add(record_id)

            else:

                for code in ancestors[item.code]:

                    topic_id = topic_cache[code]

                    if delta_topics is not None:

                        previous = delta_topics[topic_id]

                    else:

                        previous = visible_topics.setdefault(
                            topic_id, code
                        )

                    if previous != code:

                        raise AtomicSearchError(
                            "Conflicting topic identity"
                        )

                if item.kind == "topic":

                    if topic_cache[item.code] != record_id:

                        raise AtomicSearchError(
                            "Topic identity mismatch"
                        )

                    full_topics.add(record_id)

            if kind is not None and item.kind != kind:
                continue

            if not matches_query(
                item,
                normalized_query,
            ):
                continue

            if (
                total >= offset
                and (_full_list or len(page_items) < limit)
            ):
                page_items.append(item)
                # For the legacy list adapter, only ancestors of
                # matching rows not already returned as full rows
                # can contribute supplemental navigation records.
                # Flat topic rows necessarily already represent
                # their only ancestor, so do not allocate delta keys.
                if _navigation_delta and not (
                    item.kind == "topic" and len(ancestors[item.code]) == 1
                ):
                    needed_topics.update(
                        topic_cache[ancestor]
                        for ancestor in ancestors[item.code]
                    )

            total += 1

        if _navigation_delta:
            if needed_topics:
                returned_ids = {item.record_id for item in page_items}
                navigation_source = (
                    delta_topics
                    if delta_topics is not None
                    else visible_topics
                )

                navigation_rows = (
                    (record_id, navigation_source[record_id])
                    for record_id in needed_topics - returned_ids
                )
            else:
                navigation_rows = ()
        else:
            navigation_rows = visible_topics.items()

        navigation = tuple(
            ProtectedNavigationItem(
                record_id=record_id,
                code=code,
                visibility=(
                    "FULL_ACCESS"
                    if record_id in full_topics
                    else "NAVIGATION_ONLY"
                ),
            )
            for record_id, code in sorted(
                navigation_rows,
                key=itemgetter(1, 0),
            )
        )

        page = SearchPage(
            items=tuple(page_items),
            total=total,
            offset=offset,
            limit=len(page_items) if _full_list else limit,
            has_more=(
                offset + len(page_items) < total
            ),
        )

        return SearchNavigationResult(
            search=page,
            navigation=navigation,
        )

    except Exception:

        raise AtomicSearchError(
            "Protected search unavailable"
        ) from None


def atomic_session_search(
    connection,
    token,
    query="",
    *,
    kind=None,
    offset=0,
    limit=50,
):
    """Authenticate and complete both projections atomically."""

    validate_query(query)
    validate_kind(kind)
    validate_pagination(offset, limit)

    try:

        return _authorized_read(
            connection,
            token,
            lambda user_id: atomic_search_with_navigation(
                connection,
                user_id,
                query,
                kind=kind,
                offset=offset,
                limit=limit,
                now=datetime.now(timezone.utc),
            ),
        )

    except HTTPException:
        raise

    except Exception:

        raise HTTPException(
            status_code=503,
            detail="Protected search unavailable",
        ) from None
