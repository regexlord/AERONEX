
from datetime import timedelta

import pytest

from test_batch_authorization_v9 import (
    candidate,
    grant,
)

from backend.permissions.model import PermissionOrigin

from backend.permissions.branch_identity import (
    BranchIdentity,
    branch_identity_state,
)

from backend.permissions.batch_branch_identity import (
    load_branch_identity_states,
)

from backend.permissions.rule_loader import (
    PermissionLoadingError,
)

from backend.permissions import (
    identity_rule_loader_v9 as v9,
    identity_rule_loader_v10 as v10,
    identity_rule_loader_v11 as v11,
)


def all_branches(connection):

    return tuple(
        BranchIdentity(row[0], row[1])
        for row in connection.execute(
            "SELECT id,code FROM main.records "
            "WHERE kind='topic' ORDER BY id"
        )
    )


@pytest.mark.parametrize(
    "collection",
    [tuple, list, set, frozenset],
)
def test_batch_branch_parity(candidate, collection):

    c, admin, viewer, limited, now = candidate

    identities = all_branches(c)

    assert identities

    expected = {
        identity: branch_identity_state(c, identity)
        for identity in identities
    }

    assert load_branch_identity_states(
        c,
        collection(identities),
    ) == expected


def test_duplicate_identity_inputs(candidate):

    c, admin, viewer, limited, now = candidate

    identities = all_branches(c)

    assert load_branch_identity_states(
        c,
        identities * 10,
    ) == load_branch_identity_states(
        c,
        identities,
    )


@pytest.mark.parametrize(
    "invalid",
    [None, "", {}, 1, True],
)
def test_invalid_collection(candidate, invalid):

    c, admin, viewer, limited, now = candidate

    with pytest.raises(Exception):

        load_branch_identity_states(c, invalid)


@pytest.mark.parametrize(
    "invalid",
    [None, "ROOT", 1, True, ("ROOT", 1)],
)
def test_invalid_identity(candidate, invalid):

    c, admin, viewer, limited, now = candidate

    with pytest.raises(Exception):

        load_branch_identity_states(c, [invalid])


def test_empty_collection(candidate):

    c, admin, viewer, limited, now = candidate

    assert load_branch_identity_states(c, ()) == {}


def test_unknown_identity(candidate):

    c, admin, viewer, limited, now = candidate

    identity = BranchIdentity(
        9223372036854775807,
        "UNKNOWN",
    )

    with pytest.raises(Exception):

        load_branch_identity_states(c, [identity])


def test_mismatched_branch_code(candidate):

    c, admin, viewer, limited, now = candidate

    identity = all_branches(c)[0]

    wrong = BranchIdentity(
        identity.record_id,
        "INVALID-BRANCH",
    )

    with pytest.raises(Exception):

        load_branch_identity_states(c, [wrong])


@pytest.mark.parametrize("role_index", [1, 2, 3])
@pytest.mark.parametrize("origin", list(PermissionOrigin))
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
@pytest.mark.parametrize("seconds", [-1, 0, 1, 3600])
def test_loader_parity(
    candidate,
    role_index,
    origin,
    effect,
    seconds,
):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        origin,
        "branch",
        "ROOT-01",
        effect,
    )

    grant(
        candidate,
        origin,
        "record",
        "4",
        effect,
    )

    grant(
        candidate,
        origin,
        "category",
        "image",
        effect,
    )

    user_id = candidate[role_index]
    instant = now + timedelta(seconds=seconds)

    expected = v9.load_effective_permission_rules_v9(
        c,
        user_id,
        now=instant,
    )

    assert v10.load_effective_permission_rules_v10(
        c,
        user_id,
        now=instant,
    ) == expected

    assert v11.load_effective_permission_rules_v11(
        c,
        user_id,
        now=instant,
    ) == expected


@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
@pytest.mark.parametrize(
    "effect",
    ["ALLOW", "DENY"],
)
def test_batch_dependency_failure(
    candidate,
    monkeypatch,
    origin,
    effect,
):

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        origin,
        "branch",
        "ROOT-01",
        effect,
    )

    def broken(*args, **kwargs):

        raise RuntimeError("Injected batch failure")

    monkeypatch.setattr(
        v11,
        "load_branch_identity_states",
        broken,
    )

    with pytest.raises(PermissionLoadingError):

        v11.load_effective_permission_rules_v11(
            c,
            limited,
            now=now,
        )


@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
@pytest.mark.parametrize(
    "effect",
    ["ALLOW", "DENY"],
)
def test_missing_binding(
    candidate,
    origin,
    effect,
):

    from backend.permissions.branch_binding import (
        binding_table,
    )

    c, admin, viewer, limited, now = candidate

    grant(
        candidate,
        origin,
        "branch",
        "ROOT-01",
        effect,
    )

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

    for loader in (
        v9.load_effective_permission_rules_v9,
        v10.load_effective_permission_rules_v10,
        v11.load_effective_permission_rules_v11,
    ):

        with pytest.raises(PermissionLoadingError):

            loader(c, limited, now=now)


@pytest.mark.parametrize("size", [1, 10, 100, 500, 501, 1000])
def test_large_unique_branch_collection(
    candidate,
    size,
):

    c, admin, viewer, limited, now = candidate

    start = c.execute(
        "SELECT COALESCE(MAX(record_id),0) "
        "FROM main.record_identity_registry"
    ).fetchone()[0] + 1

    identities = []

    for index in range(size):

        record_id = start + index
        code = "BENCHBRANCH" + str(index)

        c.execute(
            "INSERT INTO main.records "
            "(id,code,title,kind,restricted) "
            "VALUES (?,?,?,?,?)",
            (
                record_id,
                code,
                "Synthetic branch",
                "topic",
                0,
            ),
        )

        identities.append(
            BranchIdentity(record_id, code)
        )

    def measure(operation):

        statements = []

        c.set_trace_callback(statements.append)

        try:

            result = operation()

        finally:

            c.set_trace_callback(None)

        return result, len(statements)

    expected, scalar_count = measure(
        lambda: {
            identity: branch_identity_state(c, identity)
            for identity in identities
        }
    )

    actual, batch_count = measure(
        lambda: load_branch_identity_states(
            c,
            identities,
        )
    )

    assert actual == expected

    if size >= 10:

        assert batch_count < scalar_count

    assert len(actual) == size


@pytest.mark.parametrize("size", [1, 10, 501])
def test_retired_branch_identity(candidate, size):

    c, admin, viewer, limited, now = candidate

    start = c.execute(
        "SELECT COALESCE(MAX(record_id),0) "
        "FROM main.record_identity_registry"
    ).fetchone()[0] + 1

    identities = []

    for index in range(size):

        record_id = start + index
        code = "RETIREDTEST" + str(index)

        c.execute(
            "INSERT INTO main.records "
            "(id,code,title,kind,restricted) "
            "VALUES (?,?,?,?,?)",
            (
                record_id,
                code,
                "Synthetic branch",
                "topic",
                0,
            ),
        )

        c.execute(
            "DELETE FROM main.records WHERE id=?",
            (record_id,),
        )

        identities.append(
            BranchIdentity(record_id, code)
        )

    assert load_branch_identity_states(
        c,
        identities,
    ) == {
        identity: "RETIRED"
        for identity in identities
    }


def test_retired_identity_does_not_rebind(candidate):

    c, admin, viewer, limited, now = candidate

    first_id = c.execute(
        "SELECT COALESCE(MAX(record_id),0) "
        "FROM main.record_identity_registry"
    ).fetchone()[0] + 1

    code = "RECREATEDBRANCH"

    for record_id in (first_id, first_id + 1):

        c.execute(
            "INSERT INTO main.records "
            "(id,code,title,kind,restricted) "
            "VALUES (?,?,?,?,?)",
            (
                record_id,
                code,
                "Synthetic branch",
                "topic",
                0,
            ),
        )

        if record_id == first_id:

            c.execute(
                "DELETE FROM main.records WHERE id=?",
                (record_id,),
            )

    old = BranchIdentity(first_id, code)
    new = BranchIdentity(first_id + 1, code)

    assert load_branch_identity_states(
        c,
        [old, new],
    ) == {
        old: "RETIRED",
        new: "ACTIVE",
    }


def test_missing_transaction():

    from backend.database.provider import sqlite3

    c = sqlite3.connect(":memory:")

    try:

        with pytest.raises(Exception):

            load_branch_identity_states(
                c,
                [BranchIdentity(1, "ROOT")],
            )

    finally:

        c.close()
