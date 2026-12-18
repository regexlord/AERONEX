
import pytest

from test_batch_authorization_v9 import (
    candidate,
    grant,
)

from backend.permissions.model import PermissionOrigin

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)

from backend.permissions.batch_authorization_v12 import (
    authorize_records_v12,
)

from backend.permissions.batch_authorization_v10 import (
    load_record_projections,
)

from backend.permissions.batch_projection_branches import (
    load_projection_branches,
    projection_has_valid_branches,
)

from backend.permissions.branch_identity import (
    resolve_branch_identity,
)

from backend.permissions.batch_branch_identity import (
    load_branch_identity_states,
)

INDIVIDUAL = PermissionOrigin.INDIVIDUAL
DEPARTMENT = PermissionOrigin.DEPARTMENT


@pytest.mark.parametrize(
    "size", (11, 100, 499, 500, 501, 1000)
)
@pytest.mark.parametrize(
    "role", ("admin", "viewer", "limited")
)
def test_batch_projection(candidate, size, role):

    c, admin, viewer, limited, now = candidate

    start = c.execute(
        "SELECT COALESCE(MAX(record_id),0)+1 "
        "FROM main.record_identity_registry"
    ).fetchone()[0]

    ids = tuple(range(start, start + size))

    for i, record_id in enumerate(ids):

        c.execute(
            "INSERT INTO main.records "
            "(id,code,title,kind,restricted) "
            "VALUES (?,?,?,?,?)",
            (
                record_id,
                "BATCHPROJECTION" + str(i),
                "Synthetic projection record",
                "topic",
                0,
            ),
        )

    grant(
        candidate, INDIVIDUAL,
        "category", "topic", "ALLOW"
    )

    grant(
        candidate, DEPARTMENT,
        "branch", "BATCHPROJECTION0", "DENY"
    )

    user = {
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
    }[role]

    expected = tuple(
        role != "limited" or i != 0
        for i in range(size)
    )

    projections = load_record_projections(c, ids)

    resolved, invalid = load_projection_branches(
        c, projections
    )

    assert not invalid
    assert len(resolved) == size

    for projection in projections.values():

        assert projection_has_valid_branches(
            projection, invalid
        )

        code = projection[2]

        assert resolved[code] == resolve_branch_identity(
            c, code
        )

    assert authorize_records_v9(
        c, user, ids, now=now
    ) == expected

    statements = []

    c.set_trace_callback(statements.append)

    try:

        result = authorize_records_v12(
            c, user, ids, now=now
        )

    finally:

        c.set_trace_callback(None)

    assert result == expected

    assert authorize_records_v12(
        c, user, tuple(reversed(ids)), now=now
    ) == tuple(reversed(expected))

    indexed_queries = sum(
        "INDEXED BY idx_records_upper_code_kind" in sql
        for sql in statements
    )

    assert indexed_queries >= 1

    print(
        "BATCH_PROJECTION",
        f"size={size}",
        f"role={role}",
        f"sql={len(statements)}",
        f"indexed_queries={indexed_queries}",
        "PASS",
    )


def test_missing_branch_projection(candidate):

    c, admin, viewer, limited, now = candidate

    projections = {
        999999: (
            999999,
            "document",
            "MISSINGPROJECTION",
        )
    }

    resolved, invalid = load_projection_branches(
        c, projections
    )

    assert resolved == {}
    assert invalid == frozenset(
        {"MISSINGPROJECTION"}
    )

    assert not projection_has_valid_branches(
        projections[999999], invalid
    )


def test_missing_index(candidate):

    c, admin, viewer, limited, now = candidate

    code = c.execute(
        "SELECT code FROM main.records "
        "WHERE kind='topic' LIMIT 1"
    ).fetchone()[0]

    identity = resolve_branch_identity(c, code)

    grant(
        candidate, INDIVIDUAL,
        "branch", code, "ALLOW"
    )

    ids = (identity.record_id,) * 11

    assert authorize_records_v12(
        c, limited, ids, now=now
    ) == (True,) * 11

    c.execute("SAVEPOINT index_test")

    try:

        c.execute(
            "DROP INDEX main.idx_records_upper_code_kind"
        )

        with pytest.raises(Exception):

            load_branch_identity_states(
                c, (identity,)
            )

        assert authorize_records_v12(
            c, limited, ids, now=now
        ) == (False,) * 11

    finally:

        c.execute("ROLLBACK TO index_test")
        c.execute("RELEASE index_test")

    assert authorize_records_v12(
        c, limited, ids, now=now
    ) == (True,) * 11


@pytest.mark.parametrize(
    "mode", ("duplicate", "noncanonical", "unregistered")
)
def test_corrupt_branch_projection(candidate, mode):

    c, admin, viewer, limited, now = candidate

    start = c.execute(
        "SELECT COALESCE(MAX(record_id),0)+1 "
        "FROM main.record_identity_registry"
    ).fetchone()[0]

    c.execute(
        "INSERT INTO main.records "
        "(id,code,title,kind,restricted) "
        "VALUES (?,?,?,?,?)",
        (
            start,
            "CORRUPTIONTEST",
            "Synthetic corruption target",
            "topic",
            0,
        ),
    )

    c.execute("SAVEPOINT corruption_test")

    try:

        # Remove record triggers only in the isolated
        # corruption fixture. Restore them on rollback.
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
                "INSERT INTO main.records "
                "(id,code,title,kind,restricted) "
                "VALUES (?,?,?,?,?)",
                (
                    start + 1,
                    "corruptiontest",
                    "Duplicate",
                    "topic",
                    0,
                ),
            )

        elif mode == "noncanonical":

            c.execute(
                "UPDATE main.records SET code=? "
                "WHERE id=?",
                ("corruptiontest", start),
            )

        else:

            c.execute(
                "INSERT INTO main.records "
                "(id,code,title,kind,restricted) "
                "VALUES (?,?,?,?,?)",
                (
                    start + 1,
                    "UNREGISTEREDTEST",
                    "Unregistered",
                    "topic",
                    0,
                ),
            )

        code = (
            "UNREGISTEREDTEST"
            if mode == "unregistered"
            else "CORRUPTIONTEST"
        )

        record_id = (
            start + 1
            if mode == "unregistered"
            else start
        )

        projections = {
            record_id: (
                record_id, "topic", code
            )
        }

        try:

            resolved, invalid = load_projection_branches(
                c, projections
            )

        except Exception:

            # Corruption may invalidate the entire
            # batch rather than only the affected code.
            pass

        else:

            assert code not in resolved
            assert code in invalid

            assert not projection_has_valid_branches(
                projections[record_id], invalid
            )

        ids = (record_id,) * 11

        assert authorize_records_v12(
            c, admin, ids, now=now
        ) == (False,) * 11

    finally:

        c.execute("ROLLBACK TO corruption_test")
        c.execute("RELEASE corruption_test")

    assert c.execute(
        "PRAGMA main.integrity_check"
    ).fetchall() == [("ok",)]

    assert not c.execute(
        "PRAGMA main.foreign_key_check"
    ).fetchall()

    print("CORRUPTION_PROTECTION:", mode, "PASS")
