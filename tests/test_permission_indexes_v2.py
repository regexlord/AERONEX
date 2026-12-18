import pytest

from backend.permissions.permission_indexes import (
    EXPIRATION_INDEX_NAME,
    EXPIRATION_INDEX_SQL,
    PermissionIndexError,
    install_permission_indexes,
    verify_permission_indexes,
    verify_expiration_index,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
    verify_schema_fingerprint,
    SchemaVerificationError,
)

from backend.permissions.reference_integrity import (
    verify_permission_references,
)

from test_permission_target_constraints_v2 import db

pytestmark = pytest.mark.security


def index_count(c):
    return c.execute(
        '''
        SELECT COUNT(*)
        FROM main.sqlite_master
        WHERE type='index'
        AND name NOT GLOB 'sqlite_*'
        '''
    ).fetchone()[0]


def query_plan(c, sql, params):
    return tuple(
        row[3]
        for row in c.execute(
            "EXPLAIN QUERY PLAN " + sql,
            params,
        )
    )


def test_initial_index_count(db):
    assert index_count(db[0]) == 26


def test_index_installation(db):
    c = db[0]

    created = install_permission_indexes(c)

    assert len(created) == 9
    assert EXPIRATION_INDEX_NAME in created
    assert index_count(c) == 35

    assert verify_permission_indexes(c) is True


def test_idempotent_installation(db):
    c = db[0]

    install_permission_indexes(c)

    reference = schema_fingerprint(c)

    assert install_permission_indexes(c) == ()
    assert index_count(c) == 35

    assert verify_schema_fingerprint(
        c, reference
    ) is True


def test_missing_index_rejected(db):
    with pytest.raises(PermissionIndexError):
        verify_expiration_index(db[0])


def test_removed_index_rejected(db):
    c = db[0]

    install_permission_indexes(c)

    c.execute(
        "DROP INDEX idx_individual_v2_expiration"
    )

    with pytest.raises(PermissionIndexError):
        verify_permission_indexes(c)


def test_missing_index_repair(db):
    c = db[0]

    install_permission_indexes(c)

    c.execute(
        "DROP INDEX idx_individual_v2_expiration"
    )

    assert install_permission_indexes(c) == (
        EXPIRATION_INDEX_NAME,
    )

    assert verify_permission_indexes(c) is True


@pytest.mark.parametrize("definition", (
    "ON individual_permissions_v2(created_at)",
    "ON individual_permissions_v2(user_id)",
    "ON individual_permissions_v2(expires_at DESC)",
    "ON individual_permissions_v2(expires_at,user_id)",
    "ON individual_permissions_v2(expires_at) "
    "WHERE expires_at IS NOT NULL",
    "ON department_permissions(expires_at)",
))
def test_conflicting_index_rejected(db, definition):
    c = db[0]

    c.execute(
        "CREATE INDEX "
        + EXPIRATION_INDEX_NAME
        + " "
        + definition
    )

    reference = schema_fingerprint(c)
    count = index_count(c)

    with pytest.raises(PermissionIndexError):
        install_permission_indexes(c)

    assert index_count(c) == count

    assert verify_schema_fingerprint(
        c, reference
    ) is True


def test_unique_index_conflict(db):
    c = db[0]

    c.execute(
        "CREATE UNIQUE INDEX "
        + EXPIRATION_INDEX_NAME
        + " ON individual_permissions_v2(expires_at)"
    )

    with pytest.raises(PermissionIndexError):
        install_permission_indexes(c)


def test_formatting_equivalence(db):
    c = db[0]

    c.execute(
        "CREATE INDEX idx_individual_v2_expiration "
        "ON individual_permissions_v2 ( expires_at )"
    )

    assert verify_expiration_index(c) is True


def test_schema_fingerprint_changes(db):
    c = db[0]

    original = schema_fingerprint(c)

    install_permission_indexes(c)

    assert schema_fingerprint(c) != original

    with pytest.raises(SchemaVerificationError):
        verify_schema_fingerprint(c, original)


def test_transaction_rollback(db):
    c = db[0]

    original = schema_fingerprint(c)

    c.execute("SAVEPOINT index_test")

    install_permission_indexes(c)

    assert index_count(c) == 35

    c.execute("ROLLBACK TO SAVEPOINT index_test")
    c.execute("RELEASE SAVEPOINT index_test")

    assert index_count(c) == 26

    assert verify_schema_fingerprint(
        c, original
    ) is True


def test_transaction_required(db):
    c = db[0]
    c.commit()

    with pytest.raises(Exception):
        install_permission_indexes(c)

    assert index_count(c) == 26


def test_foreign_keys_required(db):
    c = db[0]
    c.commit()

    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(Exception):
        install_permission_indexes(c)

    assert index_count(c) == 26


def test_query_only_rejected(db):
    c = db[0]

    c.execute("PRAGMA query_only=ON")

    try:
        with pytest.raises(Exception):
            install_permission_indexes(c)
    finally:
        c.execute("PRAGMA query_only=OFF")

    assert index_count(c) == 26


@pytest.mark.parametrize("sql,params,index", (
    (
        "SELECT id,code FROM records "
        "WHERE UPPER(code)=? AND kind='topic' "
        "ORDER BY id LIMIT 2",
        ("ROOT",),
        "idx_records_upper_code_kind",
    ),
    (
        "SELECT id FROM individual_permissions_v2 "
        "WHERE expires_at IS NOT NULL "
        "AND expires_at<=?",
        ("2026-12-02T00:00:00.000000+00:00",),
        "idx_individual_v2_expiration",
    ),
    (
        "SELECT id FROM department_permissions "
        "WHERE expires_at IS NOT NULL "
        "AND expires_at<=?",
        ("2026-12-02T00:00:00.000000+00:00",),
        "idx_department_permissions_expiration",
    ),
))
def test_indexed_query_plan(db, sql, params, index):
    c = db[0]

    original = c.execute(sql, params).fetchall()

    install_permission_indexes(c)

    plan = query_plan(c, sql, params)

    assert any(
        "SEARCH " in detail.upper()
        and index in detail
        for detail in plan
    )

    assert c.execute(
        sql, params
    ).fetchall() == original


@pytest.mark.parametrize("branch", (
    "ROOT",
    "ROOT-01",
    "ROOT-01-01",
    "ROOT-02",
    "ROOTX",
    "ROOT0",
    "OTHER",
    "MISSING",
))
def test_hierarchy_range_equivalence(db, branch):
    c = db[0]

    records = (
        ("ROOT", "topic"),
        ("ROOT-01", "topic"),
        ("ROOT-01-01", "topic"),
        ("ROOT-02", "topic"),
        ("ROOTX", "topic"),
        ("ROOT0", "topic"),
        ("OTHER", "topic"),
    )

    for code, kind in records:
        exists = c.execute(
            "SELECT 1 FROM records "
            "WHERE code=? AND kind=?",
            (code, kind),
        ).fetchone()

        if exists is None:
            c.execute(
                "INSERT INTO records(code,kind) "
                "VALUES (?,?)",
                (code, kind),
            )

    install_permission_indexes(c)

    original = c.execute(
        "SELECT id FROM records "
        "WHERE code=? OR code LIKE ? "
        "ORDER BY id",
        (branch, branch + "-%"),
    ).fetchall()

    optimized = c.execute(
        "SELECT id FROM records "
        "WHERE code=? OR (code>=? AND code<?) "
        "ORDER BY id",
        (branch, branch + "-", branch + "."),
    ).fetchall()

    assert optimized == original


def test_hierarchy_range_index_plan(db):
    c = db[0]

    install_permission_indexes(c)

    plan = query_plan(
        c,
        "SELECT id FROM records "
        "WHERE code=? OR (code>=? AND code<?)",
        ("ROOT", "ROOT-", "ROOT."),
    )

    searches = [
        detail
        for detail in plan
        if "SEARCH " in detail.upper()
        and "idx_records_code" in detail
    ]

    assert len(searches) >= 2


def test_verification_does_not_write(db):
    c = db[0]

    install_permission_indexes(c)

    changes = c.total_changes
    reference = schema_fingerprint(c)

    for _ in range(5):
        assert verify_permission_indexes(c) is True

    assert c.total_changes == changes

    assert verify_schema_fingerprint(
        c, reference
    ) is True


def test_reference_integrity(db):
    c = db[0]

    install_permission_indexes(c)

    assert verify_permission_references(c) is True

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]

    assert not c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()
