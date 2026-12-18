from dataclasses import asdict
from datetime import timedelta

import pytest

from test_batch_authorization_v9 import (
    candidate,
    grant,
    stamp,
    DEPARTMENT,
)

from backend.permissions.model import PermissionOrigin

from backend.permissions.permission_lifecycle import (
    table_names,
)

from backend.documents.permission_aware_search import (
    search_records,
    project_record,
    SearchValidationError,
    SearchIntegrityError,
)

ORIGINS = tuple(PermissionOrigin)

ORDER = (1, 2, 3, 4, 7, 8, 9, 10, 5, 6)


def search(data, role="limited", query="", **kwargs):
    c, admin, viewer, limited, now = data

    user_id = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }[role]

    kwargs.setdefault("now", now)

    return search_records(
        c, user_id, query, **kwargs
    )


def ids(page):
    return tuple(
        item.record_id for item in page.items
    )


def assert_empty(page):
    assert page.items == ()
    assert page.total == 0
    assert page.has_more is False


@pytest.mark.parametrize("role", ("admin", "viewer"))
def test_full_roles(candidate, role):
    result = search(candidate, role)

    assert result.total == 10
    assert ids(result) == ORDER

    records = {
        item.record_id: item
        for item in result.items
    }

    assert records[1].restricted is None
    assert records[2].restricted is None

    assert records[1].platform is None
    assert records[2].part is None

    for record_id in range(3, 11):
        assert records[record_id].restricted == 0


@pytest.mark.parametrize(
    "query",
    ("", "ROOT", "Document", "Record 8", "%", "_"),
)
def test_default_deny(candidate, query):
    assert_empty(search(candidate, query=query))


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("record_id", range(1, 11))
def test_exact_record_grant(candidate, origin, record_id):
    grant(
        candidate,
        origin,
        "record",
        str(record_id),
        "ALLOW",
    )

    result = search(candidate)

    assert result.total == 1
    assert ids(result) == (record_id,)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "scope,target,expected",
    (
        ("category", "topic", (1, 3, 7, 9, 5)),
        ("category", "document", (2, 4, 10, 6)),
        ("category", "image", (8,)),
        ("category", "catalog", ()),
        ("category", "aircraft", ()),
        ("category", "component", ()),
        ("branch", "ROOT", ORDER),
        ("branch", "ROOT-01", (3, 4, 7, 8)),
        ("branch", "ROOT-010", (9, 10)),
        ("branch", "ROOT-02", (5, 6)),
    ),
)
def test_scope_isolation(
    candidate, origin, scope, target, expected
):
    grant(
        candidate, origin,
        scope, target, "ALLOW",
    )

    result = search(candidate)

    assert ids(result) == expected
    assert result.total == len(expected)


@pytest.mark.parametrize("allow_origin", ORIGINS)
@pytest.mark.parametrize("deny_origin", ORIGINS)
@pytest.mark.parametrize("record_id", (1, 2, 4, 8, 10))
def test_deny_precedence(
    candidate, allow_origin, deny_origin, record_id
):
    grant(
        candidate, allow_origin,
        "branch", "ROOT", "ALLOW",
    )

    grant(
        candidate, deny_origin,
        "record", str(record_id), "DENY",
    )

    expected = tuple(
        value for value in ORDER
        if value != record_id
    )

    result = search(candidate)

    assert ids(result) == expected
    assert result.total == 9


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "lifecycle", ("EXPIRED", "PENDING")
)
def test_inactive_grants(
    candidate, origin, lifecycle
):
    grant(
        candidate, origin,
        "record", "8", "ALLOW", lifecycle,
    )

    assert_empty(search(candidate))


@pytest.mark.parametrize("origin", ORIGINS)
def test_revocation(candidate, origin):
    c, admin, viewer, limited, now = candidate

    permission_id = grant(
        candidate, origin,
        "record", "8", "ALLOW",
    )

    assert ids(search(candidate)) == (8,)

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
            "Search revocation regression",
        ),
    )

    assert_empty(search(candidate))


def test_department_deactivation(candidate):
    c = candidate[0]

    grant(
        candidate,
        PermissionOrigin.DEPARTMENT,
        "record", "8", "ALLOW",
    )

    assert ids(search(candidate)) == (8,)

    c.execute(
        "UPDATE main.departments "
        "SET is_active=0 WHERE department_id=?",
        (DEPARTMENT,),
    )

    assert_empty(search(candidate))


@pytest.mark.parametrize(
    "query,expected",
    (
        ("root", ORDER),
        ("ROOT-01-01", (7, 8)),
        ("record 8", (8,)),
        ("RECORD 8", (8,)),
        ("  Record 8  ", (8,)),
        ("Document", (2,)),
        ("not found", ()),
        ("%", ()),
        ("_", ()),
        ("' OR 1=1 --", ()),
        ("'; DROP TABLE records; --", ()),
    ),
)
def test_literal_search(candidate, query, expected):
    result = search(
        candidate, "admin", query=query
    )

    assert ids(result) == expected
    assert result.total == len(expected)


@pytest.mark.parametrize("origin", ORIGINS)
def test_hidden_metadata_not_searchable(candidate, origin):
    grant(
        candidate, origin,
        "record", "8", "ALLOW",
    )

    assert_empty(
        search(candidate, query="Document")
    )

    assert_empty(
        search(candidate, query="Record 10")
    )

    assert ids(
        search(candidate, query="Record 8")
    ) == (8,)


@pytest.mark.parametrize("offset", (0, 1, 4, 9, 10, 20))
@pytest.mark.parametrize("limit", (1, 3, 10, 100))
def test_pagination(candidate, offset, limit):
    result = search(
        candidate,
        "admin",
        offset=offset,
        limit=limit,
    )

    assert result.total == 10
    assert ids(result) == ORDER[offset:offset + limit]
    assert result.offset == offset
    assert result.limit == limit

    assert result.has_more == (
        offset + len(result.items) < 10
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("offset", (0, 1, 2, 3))
def test_authorized_pagination(candidate, origin, offset):
    grant(
        candidate, origin,
        "branch", "ROOT-01", "ALLOW",
    )

    expected = (3, 4, 7, 8)

    result = search(
        candidate,
        offset=offset,
        limit=2,
    )

    assert result.total == 4
    assert ids(result) == expected[offset:offset + 2]


@pytest.mark.parametrize(
    "kind,expected",
    (
        ("topic", (1, 3, 7, 9, 5)),
        ("document", (2, 4, 10, 6)),
        ("image", (8,)),
        ("catalog", ()),
        ("aircraft", ()),
        ("component", ()),
    ),
)
def test_category_filter(candidate, kind, expected):
    result = search(
        candidate, "admin", kind=kind
    )

    assert ids(result) == expected
    assert result.total == len(expected)


def test_navigation_only_not_searchable(candidate):
    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record", "8", "ALLOW",
    )

    assert ids(search(candidate)) == (8,)

    assert_empty(
        search(candidate, kind="topic")
    )


@pytest.mark.parametrize(
    "query",
    (None, 1, True, [], {}, "\x00", "\n", "a" * 257),
)
def test_invalid_query(candidate, query):
    with pytest.raises(SearchValidationError):
        search(candidate, "admin", query=query)


@pytest.mark.parametrize(
    "offset",
    (-1, True, 1.5, "0", None, 1_000_001),
)
def test_invalid_offset(candidate, offset):
    with pytest.raises(SearchValidationError):
        search(candidate, "admin", offset=offset)


@pytest.mark.parametrize(
    "limit",
    (0, -1, True, 101, 1.5, "50", None),
)
def test_invalid_limit(candidate, limit):
    with pytest.raises(SearchValidationError):
        search(candidate, "admin", limit=limit)


@pytest.mark.parametrize(
    "kind",
    ("unknown", "", 1, True, [], "DOCUMENT"),
)
def test_invalid_kind(candidate, kind):
    with pytest.raises(SearchValidationError):
        search(candidate, "admin", kind=kind)


@pytest.mark.parametrize(
    "restricted", (None, 0, 1)
)
def test_nullable_metadata_projection(restricted):
    item = project_record(
        (
            1, "ROOT", "Root", "topic",
            None, None, restricted, None,
        )
    )

    assert item.restricted is restricted
    assert item.platform is None
    assert item.part is None
    assert item.filename is None


@pytest.mark.parametrize(
    "restricted",
    (True, False, -1, 2, "0", "1", 0.0, [], {}),
)
def test_invalid_restricted_projection(restricted):
    with pytest.raises(SearchIntegrityError):
        project_record(
            (
                1, "ROOT", "Root", "topic",
                None, None, restricted, None,
            )
        )


@pytest.mark.parametrize(
    "value", (-1, 2, "invalid", 0.5)
)
def test_corrupt_metadata_fails_closed(candidate, value):
    c = candidate[0]

    c.execute(
        "UPDATE main.records "
        "SET restricted=? WHERE id=8",
        (value,),
    )

    assert_empty(search(candidate, "admin"))


def test_hidden_corruption_not_projected(candidate):
    c = candidate[0]

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "record", "8", "ALLOW",
    )

    c.execute(
        "UPDATE main.records "
        "SET restricted=2 WHERE id=10"
    )

    assert ids(search(candidate)) == (8,)


def test_public_projection(candidate):
    result = search(candidate, "admin")

    for item in result.items:
        assert set(asdict(item)) == {
            "record_id",
            "code",
            "title",
            "kind",
            "platform",
            "part",
            "restricted",
            "filename",
        }


@pytest.mark.parametrize(
    "user_id",
    (None, "", "unknown", True, 123),
)
def test_unknown_identity(candidate, user_id):
    c, admin, viewer, limited, now = candidate

    result = search_records(
        c, user_id, now=now
    )

    assert_empty(result)


@pytest.mark.parametrize("role", ("admin", "viewer", "limited"))
def test_disabled_user(candidate, role):
    c, admin, viewer, limited, now = candidate

    user_id = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }[role]

    if role == "limited":
        grant(
            candidate,
            PermissionOrigin.INDIVIDUAL,
            "branch", "ROOT", "ALLOW",
        )

    assert search(candidate, role).total == 10

    c.execute(
        "UPDATE main.users SET digest='!disabled' "
        "WHERE user_id=?",
        (user_id,),
    )

    assert_empty(search(candidate, role))


def test_viewer_demotion(candidate):
    c, admin, viewer, limited, now = candidate

    assert search(candidate, "viewer").total == 10

    c.execute(
        "UPDATE main.users SET role='03' "
        "WHERE user_id=?",
        (viewer,),
    )

    assert_empty(search(candidate, "viewer"))


def test_multi_batch_search(candidate, monkeypatch):
    import backend.documents.permission_aware_search as module

    monkeypatch.setattr(module, "BATCH_SIZE", 3)

    assert ids(search(candidate, "admin")) == ORDER

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "branch", "ROOT-01", "ALLOW",
    )

    assert ids(search(candidate)) == (3, 4, 7, 8)


def test_later_batch_failure_no_partial_results(
    candidate, monkeypatch
):
    import backend.documents.permission_aware_search as module

    monkeypatch.setattr(module, "BATCH_SIZE", 3)

    original = module.authorize_records_v9
    calls = []

    def interrupted(*args, **kwargs):
        calls.append(1)

        if len(calls) == 2:
            raise RuntimeError("Synthetic failure")

        return original(*args, **kwargs)

    monkeypatch.setattr(
        module, "authorize_records_v9", interrupted
    )

    assert_empty(search(candidate, "admin"))
    assert len(calls) == 2


@pytest.mark.parametrize(
    "invalid_result",
    (None, (), [True] * 10, (1,) * 10),
)
def test_invalid_authorization_result(
    candidate, monkeypatch, invalid_result
):
    import backend.documents.permission_aware_search as module

    monkeypatch.setattr(
        module,
        "authorize_records_v9",
        lambda *args, **kwargs: invalid_result,
    )

    assert_empty(search(candidate, "admin"))
