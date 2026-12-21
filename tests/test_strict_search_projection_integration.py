
import os
import types
import time
from pathlib import Path

import pytest

from test_batch_authorization_v9 import (
    candidate,
    grant,
)

from backend.permissions.model import PermissionOrigin

from backend.documents.atomic_search_navigation import (
    atomic_search_with_navigation,
    AtomicSearchError,
)

from backend.permissions.navigation import (
    build_navigation,
)

INDIVIDUAL = PermissionOrigin.INDIVIDUAL
DEPARTMENT = PermissionOrigin.DEPARTMENT


def load_reference():

    path = Path(
        os.environ["AERONEX_SEARCH_REFERENCE"]
    )

    module = types.ModuleType(
        "aeronex_atomic_search_reference"
    )

    module.__package__ = "backend.documents"

    exec(
        compile(
            path.read_bytes(),
            str(path),
            "exec",
        ),
        module.__dict__,
    )

    return module


def compare(
    connection,
    user_id,
    now,
    query="",
    **kwargs,
):

    reference = load_reference()

    old = reference.atomic_search_with_navigation(
        connection,
        user_id,
        query,
        now=now,
        **kwargs,
    )

    new = atomic_search_with_navigation(
        connection,
        user_id,
        query,
        now=now,
        **kwargs,
    )

    assert old == new

    return new


def add_records(connection, size):

    start = connection.execute(
        "SELECT COALESCE(MAX(record_id),0)+1 "
        "FROM main.record_identity_registry"
    ).fetchone()[0]

    rows = [
        (
            start + i,
            "SEARCHINTEGRATION" + str(i),
            "Synthetic search record",
            "topic",
            0,
        )
        for i in range(size)
    ]

    connection.executemany(
        """
        INSERT INTO main.records
        (id,code,title,kind,restricted)
        VALUES (?,?,?,?,?)
        """,
        rows,
    )

    return tuple(row[0] for row in rows)


@pytest.mark.parametrize(
    "role",
    ("admin", "viewer", "limited"),
)
@pytest.mark.parametrize(
    "policy",
    (
        "empty",
        "record_allow",
        "record_deny",
        "category_allow",
        "branch_allow",
        "branch_conflict",
        "navigation_only",
    ),
)
def test_complete_search_parity(
    candidate, role, policy
):

    c, admin, viewer, limited, now = candidate

    ids = add_records(c, 20)

    if policy == "record_allow":

        grant(
            candidate, INDIVIDUAL,
            "record", str(ids[0]), "ALLOW"
        )

    elif policy == "record_deny":

        grant(
            candidate, INDIVIDUAL,
            "record", str(ids[0]), "DENY"
        )

    elif policy == "category_allow":

        grant(
            candidate, INDIVIDUAL,
            "category", "topic", "ALLOW"
        )

    elif policy == "branch_allow":

        grant(
            candidate, INDIVIDUAL,
            "branch", "SEARCHINTEGRATION0",
            "ALLOW"
        )

    elif policy == "branch_conflict":

        grant(
            candidate, INDIVIDUAL,
            "branch", "SEARCHINTEGRATION0",
            "ALLOW"
        )

        grant(
            candidate, DEPARTMENT,
            "branch", "SEARCHINTEGRATION0",
            "DENY"
        )

    elif policy == "navigation_only":

        child_id = ids[-1] + 1

        c.execute(
            """
            INSERT INTO main.records
            (id,code,title,kind,restricted)
            VALUES (?,?,?,?,?)
            """,
            (
                child_id,
                "SEARCHINTEGRATION0",
                "Authorized child document",
                "document",
                0,
            ),
        )

        grant(
            candidate, INDIVIDUAL,
            "record", str(child_id), "ALLOW"
        )

        grant(
            candidate, DEPARTMENT,
            "record", str(ids[0]), "DENY"
        )

    user_id = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }[role]

    checks = 0

    for query in (
        "",
        "synthetic",
        "SEARCHINTEGRATION",
        "not-found",
    ):

        for kind in (
            None, "topic", "document"
        ):

            for offset, limit in (
                (0, 100),
                (0, 1),
                (1, 5),
                (100, 10),
            ):

                result = compare(
                    c,
                    user_id,
                    now,
                    query,
                    kind=kind,
                    offset=offset,
                    limit=limit,
                )

                assert result.search.offset == offset
                assert result.search.limit == limit

                checks += 1

    complete = compare(
        c, user_id, now, limit=100
    )

    reference_navigation = build_navigation(
        c, user_id, now=now
    )

    assert tuple(
        (
            item.record_id,
            item.code,
            item.visibility.value,
        )
        for item in reference_navigation
    ) == tuple(
        (
            item.record_id,
            item.code,
            item.visibility,
        )
        for item in complete.navigation
    )

    if (
        role == "limited"
        and policy == "navigation_only"
    ):

        assert complete.search.total == 1

        assert complete.search.items[0].record_id == child_id

        assert any(
            item.record_id == ids[0]
            and item.visibility == "NAVIGATION_ONLY"
            for item in complete.navigation
        )

    print(
        "COMPLETE_SEARCH_PARITY",
        f"role={role}",
        f"policy={policy}",
        f"checks={checks}",
        "PASS",
    )


@pytest.mark.parametrize(
    "size", (100, 500, 1000)
)
def test_end_to_end_query_reduction(
    candidate, size
):

    c, admin, viewer, limited, now = candidate

    add_records(c, size)

    grant(
        candidate, INDIVIDUAL,
        "category", "topic", "ALLOW"
    )

    grant(
        candidate, DEPARTMENT,
        "branch", "SEARCHINTEGRATION0",
        "DENY"
    )

    reference = load_reference()

    operations = (
        reference.atomic_search_with_navigation,
        atomic_search_with_navigation,
    )

    results = []
    counts = []
    durations = []

    for operation in operations:

        started = time.perf_counter_ns()

        result = operation(
            c, limited, "", now=now
        )

        elapsed = (
            time.perf_counter_ns() - started
        ) / 1_000_000

        statements = []

        c.set_trace_callback(statements.append)

        try:

            repeated = operation(
                c, limited, "", now=now
            )

        finally:

            c.set_trace_callback(None)

        assert repeated == result

        results.append(result)
        counts.append(len(statements))
        durations.append(elapsed)

    assert results[0] == results[1]

    assert counts[1] < counts[0]

    print(
        "END_TO_END_SEARCH",
        f"synthetic_records={size}",
        f"baseline_sql={counts[0]}",
        f"optimized_sql={counts[1]}",
        f"baseline_ms={durations[0]:.4f}",
        f"optimized_ms={durations[1]:.4f}",
        "PASS",
    )


@pytest.mark.parametrize(
    "mode",
    (
        "duplicate",
        "noncanonical",
        "unregistered",
        "missing_ancestor",
        "invalid_kind",
    ),
)
def test_complete_corruption_protection(
    candidate, mode
):

    c, admin, viewer, limited, now = candidate

    ids = add_records(c, 2)

    reference = load_reference()

    compare(c, admin, now)

    c.execute("SAVEPOINT corruption_test")

    try:

        triggers = c.execute(
            "SELECT name FROM main.sqlite_master "
            "WHERE type='trigger' "
            "AND tbl_name='records'"
        ).fetchall()

        assert triggers

        for (name,) in triggers:

            quoted = '"' + name.replace(
                '"', '""'
            ) + '"'

            c.execute(
                "DROP TRIGGER main." + quoted
            )

        if mode == "duplicate":

            c.execute(
                "UPDATE main.records SET code=? "
                "WHERE id=?",
                ("SEARCHINTEGRATION0", ids[1]),
            )

        elif mode == "noncanonical":

            c.execute(
                "UPDATE main.records SET code=? "
                "WHERE id=?",
                ("searchintegration0", ids[0]),
            )

        elif mode == "unregistered":

            c.execute(
                """
                INSERT INTO main.records
                (id,code,title,kind,restricted)
                VALUES (?,?,?,?,?)
                """,
                (
                    ids[-1] + 1,
                    "UNREGISTEREDSEARCH",
                    "Unregistered",
                    "topic",
                    0,
                ),
            )

        elif mode == "missing_ancestor":

            c.execute(
                "UPDATE main.records SET code=? "
                "WHERE id=?",
                ("ABSENT-CHILD", ids[0]),
            )

        else:

            c.execute(
                "UPDATE main.records SET kind=? "
                "WHERE id=?",
                ("invalid", ids[0]),
            )

        for user_id in (
            admin, viewer, limited
        ):

            with pytest.raises(
                reference.AtomicSearchError
            ):

                reference.atomic_search_with_navigation(
                    c, user_id, "", now=now
                )

            with pytest.raises(
                AtomicSearchError,
                match="Protected search unavailable",
            ):

                atomic_search_with_navigation(
                    c, user_id, "", now=now
                )

    finally:

        c.execute("ROLLBACK TO corruption_test")
        c.execute("RELEASE corruption_test")

    compare(c, admin, now)

    assert c.execute(
        "PRAGMA main.integrity_check"
    ).fetchall() == [("ok",)]

    assert not c.execute(
        "PRAGMA main.foreign_key_check"
    ).fetchall()

    print(
        "COMPLETE_CORRUPTION_PROTECTION",
        mode,
        "ALL_ROLES PASS",
    )


def test_missing_index(candidate):

    c, admin, viewer, limited, now = candidate

    compare(c, admin, now)

    c.execute("SAVEPOINT missing_index")

    try:

        c.execute(
            "DROP INDEX main.idx_records_upper_code_kind"
        )

        for user_id in (
            admin, viewer, limited
        ):

            with pytest.raises(AtomicSearchError):

                atomic_search_with_navigation(
                    c, user_id, "", now=now
                )

    finally:

        c.execute("ROLLBACK TO missing_index")
        c.execute("RELEASE missing_index")

    compare(c, admin, now)

    print("MISSING_INDEX_PROTECTION: PASS")


@pytest.mark.parametrize(
    "user_id",
    (
        None,
        "",
        "unknown-user",
        "00000000-0000-4000-8000-000000000099",
    ),
)
def test_unknown_user(candidate, user_id):

    c, admin, viewer, limited, now = candidate

    reference = load_reference()

    with pytest.raises(
        reference.AtomicSearchError
    ):

        reference.atomic_search_with_navigation(
            c, user_id, "", now=now
        )

    with pytest.raises(AtomicSearchError):

        atomic_search_with_navigation(
            c, user_id, "", now=now
        )
