
from datetime import timedelta

import pytest

from test_batch_authorization_v9 import (
    candidate,
    grant,
)

from backend.permissions.model import (
    PermissionOrigin,
)

from backend.permissions.rule_loader import (
    PermissionLoadingError,
)

from backend.permissions import (
    identity_rule_loader_v9 as old,
    identity_rule_loader_v10 as new,
)


@pytest.mark.parametrize("role_index", [1, 2, 3])
@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
@pytest.mark.parametrize(
    "effect",
    ["ALLOW", "DENY"],
)
@pytest.mark.parametrize(
    "seconds",
    [-1, 0, 1, 3600],
)
def test_effective_loader_parity(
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

    expected = old.load_effective_permission_rules_v9(
        c,
        user_id,
        now=instant,
    )

    actual = new.load_effective_permission_rules_v10(
        c,
        user_id,
        now=instant,
    )

    assert actual == expected


@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
@pytest.mark.parametrize(
    "effect",
    ["ALLOW", "DENY"],
)
def test_branch_validation_count(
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

    expected = old.load_effective_permission_rules_v9(
        c,
        limited,
        now=now,
    )

    calls = []
    original = new.branch_identity_state

    def observed(connection, identity):

        calls.append(identity)

        return original(
            connection,
            identity,
        )

    monkeypatch.setattr(
        new,
        "branch_identity_state",
        observed,
    )

    actual = new.load_effective_permission_rules_v10(
        c,
        limited,
        now=now,
    )

    assert actual == expected
    assert len(calls) == 1
    assert calls[0].code == "ROOT-01"


@pytest.mark.parametrize(
    "origin",
    list(PermissionOrigin),
)
@pytest.mark.parametrize(
    "effect",
    ["ALLOW", "DENY"],
)
def test_branch_validation_failure(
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

    def fail(*args, **kwargs):
        raise RuntimeError("Injected identity failure")

    monkeypatch.setattr(
        new,
        "branch_identity_state",
        fail,
    )

    with pytest.raises(PermissionLoadingError):

        new.load_effective_permission_rules_v10(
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
def test_sql_query_reduction(
    candidate,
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

    def measure(loader):

        statements = []

        c.set_trace_callback(statements.append)

        try:

            result = loader(
                c,
                limited,
                now=now,
            )

        finally:
            c.set_trace_callback(None)

        return result, len(statements)

    previous, old_count = measure(
        old.load_effective_permission_rules_v9
    )

    optimized, new_count = measure(
        new.load_effective_permission_rules_v10
    )

    assert optimized == previous
    assert new_count < old_count


@pytest.mark.parametrize(
    "invalid_user",
    [None, "", "invalid", 1, True],
)
def test_invalid_user(candidate, invalid_user):

    c, admin, viewer, limited, now = candidate

    with pytest.raises(PermissionLoadingError):

        new.load_effective_permission_rules_v10(
            c,
            invalid_user,
            now=now,
        )


@pytest.mark.parametrize("role_index", [1, 2, 3])
def test_missing_identity_trigger(
    candidate,
    role_index,
):

    c, admin, viewer, limited, now = candidate

    c.execute(
        "DROP TRIGGER records_identity_update_guard"
    )

    for loader in (
        old.load_effective_permission_rules_v9,
        new.load_effective_permission_rules_v10,
    ):

        with pytest.raises(PermissionLoadingError):

            loader(
                c,
                candidate[role_index],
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
def test_missing_branch_binding(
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
        old.load_effective_permission_rules_v9,
        new.load_effective_permission_rules_v10,
    ):

        with pytest.raises(PermissionLoadingError):

            loader(
                c,
                limited,
                now=now,
            )
