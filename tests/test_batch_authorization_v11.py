
import random

import pytest

from test_batch_authorization_v9 import (
    candidate,
    grant,
)

from backend.permissions.model import PermissionOrigin

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)

from backend.permissions.batch_authorization_v10 import (
    authorize_records_v10,
)

from backend.permissions import batch_authorization_v11 as engine


@pytest.mark.parametrize(
    "size",
    [1, 2, 9, 10, 11, 12, 100, 499, 500, 501, 1000],
)
def test_dispatch_boundary(monkeypatch, size):

    calls = []
    connection = object()
    timestamp = object()

    def small(c, u, ids, *, now=None):
        calls.append(("V9", c, u, ids, now))
        return (True,) * len(ids)

    def large(c, u, ids, *, now=None):
        calls.append(("V10", c, u, ids, now))
        return (False,) * len(ids)

    monkeypatch.setattr(
        engine,
        "authorize_records_v9",
        small,
    )

    monkeypatch.setattr(
        engine,
        "authorize_records_v10",
        large,
    )

    ids = tuple(range(1, size + 1))

    result = engine.authorize_records_v11(
        connection,
        "actor",
        ids,
        now=timestamp,
    )

    expected_engine = (
        "V9" if size <= 10 else "V10"
    )

    assert calls == [
        (
            expected_engine,
            connection,
            "actor",
            ids,
            timestamp,
        )
    ]

    assert result == (size <= 10,) * size


@pytest.mark.parametrize(
    "invalid",
    [None, {}, set(), "123", 1, tuple(range(1001))],
)
def test_invalid_batch(invalid):

    with pytest.raises(ValueError):

        engine.authorize_records_v11(
            None,
            "actor",
            invalid,
        )


def test_empty_batch():

    assert engine.authorize_records_v11(
        None,
        None,
        (),
    ) == ()


@pytest.mark.parametrize("size", [1, 10, 11, 100])
@pytest.mark.parametrize(
    "invalid_result",
    [None, [], (1,), (True,), "invalid"],
)
def test_invalid_engine_result(
    monkeypatch,
    size,
    invalid_result,
):

    def malformed(*args, **kwargs):

        if invalid_result == (True,) and size == 1:
            return (True, False)

        return invalid_result

    monkeypatch.setattr(
        engine,
        "authorize_records_v9",
        malformed,
    )

    monkeypatch.setattr(
        engine,
        "authorize_records_v10",
        malformed,
    )

    assert engine.authorize_records_v11(
        None,
        "actor",
        tuple(range(1, size + 1)),
    ) == (False,) * size


@pytest.mark.parametrize("size", [1, 10, 11, 100])
def test_failure_never_retries_other_engine(
    monkeypatch,
    size,
):

    calls = []

    def broken(*args, **kwargs):
        calls.append("broken")
        raise RuntimeError("Injected failure")

    def alternative(*args, **kwargs):
        calls.append("alternative")
        return (True,) * size

    monkeypatch.setattr(
        engine,
        "authorize_records_v9",
        broken if size <= 10 else alternative,
    )

    monkeypatch.setattr(
        engine,
        "authorize_records_v10",
        alternative if size <= 10 else broken,
    )

    assert engine.authorize_records_v11(
        None,
        "actor",
        tuple(range(1, size + 1)),
    ) == (False,) * size

    assert calls == ["broken"]


@pytest.mark.parametrize("role_index", [1, 2, 3])
@pytest.mark.parametrize(
    "size",
    [1, 2, 9, 10, 11, 12, 50, 100, 500, 501, 1000],
)
def test_real_database_parity(
    candidate,
    role_index,
    size,
):

    c, admin, viewer, limited, now = candidate

    for origin in (
        PermissionOrigin.INDIVIDUAL,
        PermissionOrigin.DEPARTMENT,
    ):

        grant(
            candidate,
            origin,
            "branch",
            "ROOT-01",
            "ALLOW",
        )

        grant(
            candidate,
            origin,
            "record",
            "4",
            "DENY",
        )

        grant(
            candidate,
            origin,
            "category",
            "image",
            "ALLOW",
        )

    user_id = candidate[role_index]

    valid_ids = tuple(
        row[0]
        for row in c.execute(
            "SELECT id FROM main.records ORDER BY id"
        )
    )

    pool = valid_ids + (
        None,
        True,
        False,
        0,
        -1,
        "2",
        2.0,
        [],
        {},
        9223372036854775807,
        9223372036854775808,
    )

    rng = random.Random(
        11613 + role_index * 1000 + size
    )

    ids = tuple(
        rng.choice(pool)
        for _ in range(size)
    )

    expected = authorize_records_v9(
        c,
        user_id,
        ids,
        now=now,
    )

    assert authorize_records_v10(
        c,
        user_id,
        ids,
        now=now,
    ) == expected

    assert engine.authorize_records_v11(
        c,
        user_id,
        ids,
        now=now,
    ) == expected

    assert engine.authorize_records_v11(
        c,
        user_id,
        list(ids),
        now=now,
    ) == expected


@pytest.mark.parametrize("size", [1, 10, 11, 100])
def test_missing_transaction(size):

    from backend.database.provider import sqlite3

    c = sqlite3.connect(":memory:")

    try:

        assert engine.authorize_records_v11(
            c,
            "invalid",
            tuple(range(1, size + 1)),
        ) == (False,) * size

    finally:
        c.close()
