from dataclasses import asdict

import pytest

from test_batch_authorization_v9 import (
    candidate,
    grant,
    stamp,
)

from backend.permissions.model import (
    PermissionOrigin,
)

from backend.permissions.permission_lifecycle import (
    table_names,
)

from backend.documents import (
    permission_aware_search as module,
)

from backend.documents.protected_search_navigation import (
    search_with_navigation,
)

ORIGINS = tuple(PermissionOrigin)

ORDER = (1, 2, 3, 4, 7, 8, 9, 10, 5, 6)

KINDS = (
    "topic",
    "document",
    "image",
    "catalog",
    "aircraft",
    "component",
)


def execute(data, query="", role="limited", **kwargs):

    c, admin, viewer, limited, now = data

    user_id = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }[role]

    kwargs.setdefault("now", now)

    return module.search_records(
        c,
        user_id,
        query,
        **kwargs,
    )


def ids(page):

    return tuple(
        item.record_id
        for item in page.items
    )


def assert_page(page, expected, offset, limit):

    assert page.total == len(expected)

    assert ids(page) == (
        expected[offset:offset + limit]
    )

    assert page.offset == offset
    assert page.limit == limit

    assert page.has_more is (
        offset + len(page.items) < len(expected)
    )

    assert len(page.items) <= limit

    assert len(ids(page)) == len(set(ids(page)))


def revoke(data, origin, permission_id):

    c, admin, viewer, limited, now = data

    _, table = table_names(origin)

    c.execute(
        f"""
        INSERT INTO main.{table}
        (permission_id,revoked_by,revoked_at,reason)
        VALUES (?,?,?,?)
        """,
        (
            permission_id,
            admin,
            stamp(now),
            "Search count security regression",
        ),
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("offset", (0, 1, 2, 3, 10, 1000000))
@pytest.mark.parametrize("limit", (1, 2, 3, 100))
def test_exact_grant_count_and_pagination(
    candidate, origin, offset, limit
):

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    page = execute(
        candidate,
        offset=offset,
        limit=limit,
    )

    assert_page(page, (8,), offset, limit)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("offset", (0, 1, 10))
def test_category_count_isolation(
    candidate, origin, kind, offset
):

    grant(
        candidate,
        origin,
        "branch",
        "ROOT-01",
        "ALLOW",
    )

    expected = {
        "topic": (3, 7),
        "document": (4,),
        "image": (8,),
        "catalog": (),
        "aircraft": (),
        "component": (),
    }[kind]

    page = execute(
        candidate,
        kind=kind,
        offset=offset,
        limit=1,
    )

    assert_page(page, expected, offset, 1)


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize("offset", (0, 1, 3, 9))
def test_denied_records_excluded_from_total(
    candidate, allow_origin, deny_origin, offset
):

    grant(
        candidate,
        allow_origin,
        "branch",
        "ROOT",
        "ALLOW",
    )

    grant(
        candidate,
        deny_origin,
        "record",
        "8",
        "DENY",
    )

    expected = tuple(
        record_id
        for record_id in ORDER
        if record_id != 8
    )

    page = execute(
        candidate,
        offset=offset,
        limit=2,
    )

    assert_page(page, expected, offset, 2)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "field",
    ("title", "platform", "part", "filename", "stored"),
)
@pytest.mark.parametrize("offset", (0, 1, 10))
def test_hidden_metadata_noninterference(
    candidate, origin, field, offset
):

    c = candidate[0]

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    secret = "PRIVATE-SEARCH-METADATA-98765"

    before = execute(
        candidate,
        offset=offset,
        limit=1,
    )

    before_query = execute(
        candidate,
        query=secret,
        offset=offset,
        limit=1,
    )

    c.execute(
        f"UPDATE main.records SET {field}=? "
        "WHERE id<>8",
        (secret,),
    )

    after = execute(
        candidate,
        offset=offset,
        limit=1,
    )

    after_query = execute(
        candidate,
        query=secret,
        offset=offset,
        limit=1,
    )

    assert before == after
    assert before_query == after_query

    assert after_query.total == 0
    assert after_query.items == ()
    assert after_query.has_more is False

    assert secret not in repr(after)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "text,query",
    (
        ("Stra\u00dfe", "STRASSE"),
        ("\u0130zmir", "\u0130ZMIR"),
        ("\u0410\u042d\u0420\u041e",
         "\u0430\u044d\u0440\u043e"),
        ("\u0259", "\u018f"),
        ("\u00e9", "e\u0301"),
        ("\uff21\uff22\uff23", "abc"),
        ("\u0141\u00f3d\u017a",
         "\u0142\u00f3d\u017a"),
        ("\u010c\u0107\u017e",
         "\u010d\u0107\u017e"),
    ),
)
def test_unicode_authorized_search(
    candidate, origin, text, query
):

    c = candidate[0]

    c.execute(
        "UPDATE main.records SET title=? "
        "WHERE id IN (8,10)",
        (text,),
    )

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    page = execute(
        candidate,
        query=query,
    )

    assert ids(page) == (8,)
    assert page.total == 1
    assert page.has_more is False


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "query",
    (
        "%",
        "_",
        "*",
        "?",
        "[ROOT]",
        "' OR 1=1 --",
        "'; DROP TABLE records; --",
    ),
)
def test_literal_special_character_isolation(
    candidate, origin, query
):

    c = candidate[0]

    c.execute(
        "UPDATE main.records SET title=? "
        "WHERE id=10",
        (query,),
    )

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    page = execute(
        candidate,
        query=query,
    )

    assert_page(page, (), 0, 50)

    assert c.execute(
        "SELECT COUNT(*) FROM main.records"
    ).fetchone()[0] == 10


@pytest.mark.parametrize(
    "role",
    ("admin", "viewer", "limited"),
)
@pytest.mark.parametrize(
    "batch_size",
    (1, 2, 3, 4, 7, 500),
)
def test_batch_boundary_consistency(
    candidate, monkeypatch, role, batch_size
):

    if role == "limited":

        grant(
            candidate,
            PermissionOrigin.INDIVIDUAL,
            "branch",
            "ROOT-01",
            "ALLOW",
        )

    expected = execute(
        candidate,
        role=role,
        limit=100,
    )

    monkeypatch.setattr(
        module,
        "BATCH_SIZE",
        batch_size,
    )

    actual = execute(
        candidate,
        role=role,
        limit=100,
    )

    assert actual == expected


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("limit", (1, 2, 3, 4, 100))
def test_complete_page_traversal(
    candidate, origin, limit
):

    grant(
        candidate,
        origin,
        "branch",
        "ROOT-01",
        "ALLOW",
    )

    expected = (3, 4, 7, 8)

    collected = []
    offset = 0

    while True:

        page = execute(
            candidate,
            offset=offset,
            limit=limit,
        )

        assert_page(
            page,
            expected,
            offset,
            limit,
        )

        collected.extend(ids(page))

        if not page.has_more:
            break

        assert page.items

        offset += len(page.items)

        assert offset <= len(expected)

    assert tuple(collected) == expected
    assert len(collected) == len(set(collected))


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("offset", (0, 1, 2, 10))
def test_count_after_revocation(
    candidate, origin, offset
):

    permission_id = grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    grant(
        candidate,
        origin,
        "record",
        "10",
        "ALLOW",
    )

    before = execute(
        candidate,
        offset=offset,
        limit=1,
    )

    assert_page(
        before,
        (8, 10),
        offset,
        1,
    )

    revoke(
        candidate,
        origin,
        permission_id,
    )

    after = execute(
        candidate,
        offset=offset,
        limit=1,
    )

    assert_page(
        after,
        (10,),
        offset,
        1,
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "query,kind",
    (
        ("", None),
        ("ROOT", "topic"),
        ("Document", "document"),
        ("Record 8", "image"),
        ("not-found", None),
    ),
)
def test_navigation_entries_not_counted(
    candidate, origin, query, kind
):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    standalone = execute(
        candidate,
        query=query,
        kind=kind,
    )

    combined = search_with_navigation(
        c,
        limited,
        query,
        kind=kind,
        now=now,
    )

    assert combined.search == standalone

    assert {
        item.record_id
        for item in combined.navigation
    } == {1, 3, 7}

    assert combined.search.total <= 1

    assert all(
        item.record_id == 8
        for item in combined.search.items
    )


@pytest.mark.parametrize(
    "invalid_result",
    (
        None,
        (),
        (True,),
        [True, True],
        (1, 1),
        (None, None),
    ),
)
def test_later_batch_invalid_decisions(
    candidate, monkeypatch, invalid_result
):

    monkeypatch.setattr(
        module,
        "BATCH_SIZE",
        2,
    )

    original = module.authorize_records_v9
    calls = []

    def authorize(*args, **kwargs):

        calls.append(1)

        if len(calls) == 2:
            return invalid_result

        return original(*args, **kwargs)

    monkeypatch.setattr(
        module,
        "authorize_records_v9",
        authorize,
    )

    result = execute(
        candidate,
        role="admin",
        limit=1,
    )

    assert len(calls) == 2
    assert_page(result, (), 0, 1)


@pytest.mark.parametrize(
    "invalid_value",
    (-1, 2, "invalid", 0.5),
)
def test_later_metadata_error_discards_count(
    candidate, monkeypatch, invalid_value
):

    c = candidate[0]

    monkeypatch.setattr(
        module,
        "BATCH_SIZE",
        2,
    )

    c.execute(
        "UPDATE main.records SET restricted=? "
        "WHERE id=6",
        (invalid_value,),
    )

    page = execute(
        candidate,
        role="admin",
        limit=1,
    )

    assert_page(page, (), 0, 1)


@pytest.mark.parametrize("origin", ORIGINS)
def test_authorized_metadata_projection_only(
    candidate, monkeypatch, origin
):

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    projected = []

    original = module.project_record

    def capture(row):

        projected.append(row[0])

        return original(row)

    monkeypatch.setattr(
        module,
        "project_record",
        capture,
    )

    page = execute(candidate)

    assert projected == [8]
    assert ids(page) == (8,)

    assert set(asdict(page.items[0])) == {
        "record_id",
        "code",
        "title",
        "kind",
        "platform",
        "part",
        "restricted",
        "filename",
    }


@pytest.mark.parametrize("origin", ORIGINS)
def test_filename_not_searchable(
    candidate, origin
):

    c = candidate[0]

    secret = "UNIQUE-FILENAME-SEARCH-91723.pdf"

    c.execute(
        "UPDATE main.records SET filename=? "
        "WHERE id=8",
        (secret,),
    )

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    page = execute(candidate)

    assert ids(page) == (8,)
    assert page.items[0].filename == secret

    filtered = execute(
        candidate,
        query=secret,
    )

    assert_page(filtered, (), 0, 50)


@pytest.mark.parametrize(
    "field",
    ("title", "platform", "part"),
)
@pytest.mark.parametrize("origin", ORIGINS)
def test_supported_search_fields(
    candidate, field, origin
):

    c = candidate[0]

    secret = "UNIQUE-FIELD-SEARCH-82461"

    c.execute(
        f"UPDATE main.records SET {field}=? "
        "WHERE id IN (8,10)",
        (secret,),
    )

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    result = execute(
        candidate,
        query=secret.lower(),
    )

    assert ids(result) == (8,)
    assert result.total == 1


@pytest.mark.parametrize(
    "query",
    (
        "x" * 257,
        "\ufb03" * 100,
        "\u202e",
        "\x00",
        "\n",
        "\ud800",
    ),
)
def test_invalid_normalized_query(
    candidate, query
):

    with pytest.raises(
        module.SearchValidationError
    ):

        execute(
            candidate,
            query=query,
        )


@pytest.mark.parametrize(
    "query",
    (
        "x" * 256,
        "\ufb03" * 85,
        "",
        "   ",
    ),
)
def test_valid_query_boundary(
    candidate, query
):

    page = execute(
        candidate,
        query=query,
        role="admin",
    )

    expected = (
        ORDER
        if not query.strip()
        else ()
    )

    assert_page(
        page,
        expected,
        0,
        50,
    )


@pytest.mark.parametrize("origin", ORIGINS)
def test_hidden_record_removal_noninterference(
    candidate, origin
):

    c = candidate[0]

    grant(
        candidate,
        origin,
        "record",
        "8",
        "ALLOW",
    )

    before = execute(candidate)

    c.execute(
        "DELETE FROM main.records WHERE id=10"
    )

    after = execute(candidate)

    assert before == after
    assert ids(after) == (8,)
    assert after.total == 1
