
from datetime import timedelta

import pytest

from test_batch_authorization_v9 import (
    candidate,
    grant,
)

from backend.permissions.model import PermissionOrigin

from backend.permissions import (
    batch_authorization_v9 as v9,
    batch_authorization_v10 as v10,
    batch_authorization_v11 as v11,
    batch_authorization_v12 as v12,
)


def record_ids(connection, size):

    available = tuple(
        row[0]
        for row in connection.execute(
            "SELECT id FROM main.records ORDER BY id"
        )
    )

    assert available

    return tuple(
        available[index % len(available)]
        for index in range(size)
    )


@pytest.mark.parametrize("role_index", [1, 2, 3])
@pytest.mark.parametrize("size", [1, 5, 10, 11, 50, 100, 500, 1000])
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
@pytest.mark.parametrize("origin", list(PermissionOrigin))
def test_engine_decision_parity(
    candidate,
    role_index,
    size,
    effect,
    origin,
):

    c, admin, viewer, limited, now = candidate

    grant(candidate, origin, "branch", "ROOT-01", effect)
    grant(candidate, origin, "record", "4", effect)
    grant(candidate, origin, "category", "image", effect)

    ids = record_ids(c, size)
    user_id = candidate[role_index]

    expected = v9.authorize_records_v9(
        c, user_id, ids, now=now
    )

    assert v10.authorize_records_v10(
        c, user_id, ids, now=now
    ) == expected

    assert v11.authorize_records_v11(
        c, user_id, ids, now=now
    ) == expected

    actual = v12.authorize_records_v12(
        c, user_id, ids, now=now
    )

    assert actual == expected
    assert type(actual) is tuple
    assert len(actual) == size
    assert all(type(value) is bool for value in actual)


@pytest.mark.parametrize("size", [1, 10, 11, 1000])
@pytest.mark.parametrize("role_index", [1, 2, 3])
def test_single_loader_invocation(
    candidate,
    monkeypatch,
    size,
    role_index,
):

    c, admin, viewer, limited, now = candidate

    original = v12.load_effective_permission_rules_v11
    calls = []

    def observed(*args, **kwargs):

        calls.append(1)

        return original(*args, **kwargs)

    monkeypatch.setattr(
        v12,
        "load_effective_permission_rules_v11",
        observed,
    )

    ids = record_ids(c, size)

    actual = v12.authorize_records_v12(
        c,
        candidate[role_index],
        ids,
        now=now,
    )

    assert actual == v9.authorize_records_v9(
        c,
        candidate[role_index],
        ids,
        now=now,
    )

    assert len(calls) == 1


@pytest.mark.parametrize("size", [1, 10, 11, 100])
def test_loader_failure_denies_every_record(
    candidate,
    monkeypatch,
    size,
):

    c, admin, viewer, limited, now = candidate

    def fail(*args, **kwargs):

        raise RuntimeError("Injected loader failure")

    monkeypatch.setattr(
        v12,
        "load_effective_permission_rules_v11",
        fail,
    )

    assert v12.authorize_records_v12(
        c,
        admin,
        record_ids(c, size),
        now=now,
    ) == (False,) * size


@pytest.mark.parametrize("size", [1, 10, 11, 100])
def test_adaptive_dispatch(
    candidate,
    monkeypatch,
    size,
):

    c, admin, viewer, limited, now = candidate

    calls = []

    def small(connection, user_id, ids, *, now=None):

        calls.append("small")
        return (True,) * len(ids)

    def large(connection, user_id, ids, *, now=None):

        calls.append("large")
        return (True,) * len(ids)

    monkeypatch.setattr(
        v12, "authorize_small_batch_v12", small
    )

    monkeypatch.setattr(
        v12, "authorize_large_batch_v12", large
    )

    assert v12.authorize_records_v12(
        c, admin, record_ids(c, size), now=now
    ) == (True,) * size

    assert calls == [
        "small" if size <= 10 else "large"
    ]


@pytest.mark.parametrize("size", [1, 11])
@pytest.mark.parametrize(
    "invalid_result",
    [None, [], (1,), (True, False), "invalid"],
)
def test_invalid_engine_result(
    candidate,
    monkeypatch,
    size,
    invalid_result,
):

    c, admin, viewer, limited, now = candidate

    def invalid(*args, **kwargs):

        return invalid_result

    monkeypatch.setattr(
        v12,
        "authorize_small_batch_v12",
        invalid,
    )

    monkeypatch.setattr(
        v12,
        "authorize_large_batch_v12",
        invalid,
    )

    assert v12.authorize_records_v12(
        c, admin, record_ids(c, size), now=now
    ) == (False,) * size


@pytest.mark.parametrize("size", [1, 11, 100])
@pytest.mark.parametrize("role_index", [1, 2, 3])
def test_missing_identity_protection(
    candidate,
    size,
    role_index,
):

    c, admin, viewer, limited, now = candidate

    c.execute(
        "DROP TRIGGER records_identity_update_guard"
    )

    ids = record_ids(c, size)

    for engine in (
        v9.authorize_records_v9,
        v10.authorize_records_v10,
        v11.authorize_records_v11,
        v12.authorize_records_v12,
    ):

        assert engine(
            c,
            candidate[role_index],
            ids,
            now=now,
        ) == (False,) * size


@pytest.mark.parametrize("size", [1, 11, 100])
@pytest.mark.parametrize("origin", list(PermissionOrigin))
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
def test_missing_branch_binding(
    candidate,
    size,
    origin,
    effect,
):

    from backend.permissions.branch_binding import (
        binding_table,
    )

    c, admin, viewer, limited, now = candidate

    grant(candidate, origin, "branch", "ROOT-01", effect)

    table = binding_table(origin)
    trigger = table + "_no_delete"

    sql = c.execute(
        "SELECT sql FROM main.sqlite_master "
        "WHERE type='trigger' AND name=?",
        (trigger,),
    ).fetchone()[0]

    c.execute("DROP TRIGGER " + trigger)
    c.execute("DELETE FROM main." + table)
    c.execute(sql)

    ids = record_ids(c, size)

    for engine in (
        v9.authorize_records_v9,
        v12.authorize_records_v12,
    ):

        assert engine(
            c, limited, ids, now=now
        ) == (False,) * size


@pytest.mark.parametrize("size", [1, 10, 11, 100])
@pytest.mark.parametrize("seconds", [-1, 0, 1, 3600])
def test_temporal_decision_parity(
    candidate,
    size,
    seconds,
):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "branch",
        "ROOT-01",
        "ALLOW",
    )

    grant(
        candidate,
        PermissionOrigin.DEPARTMENT,
        "category",
        "image",
        "DENY",
    )

    ids = record_ids(c, size)
    instant = now + timedelta(seconds=seconds)

    assert v12.authorize_records_v12(
        c, limited, ids, now=instant
    ) == v9.authorize_records_v9(
        c, limited, ids, now=instant
    )


@pytest.mark.parametrize(
    "invalid",
    [None, "", {}, set(), 1, True],
)
def test_invalid_collection(candidate, invalid):

    c, admin, viewer, limited, now = candidate

    with pytest.raises(ValueError):

        v12.authorize_records_v12(
            c, admin, invalid, now=now
        )


def test_oversized_batch(candidate):

    c, admin, viewer, limited, now = candidate

    with pytest.raises(ValueError):

        v12.authorize_records_v12(
            c, admin, [1] * 1001, now=now
        )


@pytest.mark.parametrize("collection", [tuple, list])
def test_empty_batch(candidate, collection):

    c, admin, viewer, limited, now = candidate

    assert v12.authorize_records_v12(
        c, admin, collection(), now=now
    ) == ()


@pytest.mark.parametrize("size", [1, 11, 100])
def test_invalid_record_id_parity(candidate, size):

    c, admin, viewer, limited, now = candidate

    values = (
        None,
        True,
        False,
        "",
        "1",
        -1,
        0,
        9223372036854775808,
        [],
        {},
        1.0,
    )

    ids = tuple(
        values[index % len(values)]
        for index in range(size)
    )

    assert v12.authorize_records_v12(
        c, admin, ids, now=now
    ) == (False,) * size


@pytest.mark.parametrize("size", [1, 11])
def test_no_transaction(candidate, size):

    c, admin, viewer, limited, now = candidate

    ids = record_ids(c, size)

    c.commit()

    assert v12.authorize_records_v12(
        c, admin, ids, now=now
    ) == (False,) * size


@pytest.mark.parametrize("size", [1, 11, 100])
def test_no_persistent_permission_cache(
    candidate,
    size,
):

    c, admin, viewer, limited, now = candidate

    ids = record_ids(c, size)

    before = v12.authorize_records_v12(
        c, limited, ids, now=now
    )

    grant(
        candidate,
        PermissionOrigin.INDIVIDUAL,
        "branch",
        "ROOT",
        "ALLOW",
    )

    after = v12.authorize_records_v12(
        c, limited, ids, now=now
    )

    assert after == v9.authorize_records_v9(
        c, limited, ids, now=now
    )

    assert before != after
