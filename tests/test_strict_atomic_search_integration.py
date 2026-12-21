import pytest

from backend.database.provider import sqlite3

from backend.permissions import batch_authorization_v9 as engine

from backend.permissions.model import PermissionScope

from backend.permissions.strict_search_authorization import (
    StrictAuthorizationError,
    authorize_strict_search_record,
)

from backend.documents import atomic_search_navigation as atomic

from types import SimpleNamespace


@pytest.fixture
def database():
    connection = sqlite3.connect(":memory:")

    connection.execute("PRAGMA foreign_keys=ON")

    connection.execute("""
        CREATE TABLE records(
            id INTEGER PRIMARY KEY,
            code TEXT,
            title TEXT,
            kind TEXT,
            platform TEXT,
            part TEXT,
            restricted INTEGER,
            filename TEXT
        )
    """)

    connection.execute("""
        CREATE TABLE record_identity_registry(
            record_id INTEGER PRIMARY KEY
        )
    """)

    connection.executemany(
        """
        INSERT INTO records(
            id,code,title,kind,restricted
        ) VALUES(?,?,?,?,?)
        """,
        [
            (1,"ROOT","Root","topic",0),
            (2,"ROOT-A","Branch A","topic",0),
            (3,"ROOT-A","Document A","document",0),
            (4,"ROOT-B","Branch B","topic",0),
            (5,"ROOT-B","Document B","document",0),
        ],
    )

    connection.executemany(
        """
        INSERT INTO record_identity_registry(record_id)
        VALUES(?)
        """,
        [(1,), (2,), (3,), (4,), (5,)],
    )

    connection.execute("""
        CREATE INDEX idx_records_upper_code_kind
        ON records(UPPER(code), kind)
    """)

    connection.commit()
    connection.execute("BEGIN")

    try:
        yield connection
    finally:
        if connection.in_transaction:
            connection.rollback()
        connection.close()


def strict(connection, record_id, role, allow=(), deny=()):
    return authorize_strict_search_record(
        connection,
        role,
        record_id,
        frozenset(allow),
        frozenset(deny),
        {},
    )


KEYS = (
    (PermissionScope.RECORD, "3"),
    (PermissionScope.CATEGORY, "document"),
    (PermissionScope.BRANCH, "ROOT"),
    (PermissionScope.BRANCH, "ROOT-A"),
)


@pytest.mark.parametrize("role", ["01", "02", "03"])
@pytest.mark.parametrize("record_id", [1, 2, 3, 4, 5])
@pytest.mark.parametrize("allow", [(), *[(key,) for key in KEYS]])
def test_real_database_parity(
    database, role, record_id, allow
):
    expected = engine.authorize_loaded_record(
        database,
        role,
        record_id,
        frozenset(allow),
        frozenset(),
        {},
    )

    assert strict(
        database, record_id, role, allow
    ) is expected


@pytest.mark.parametrize("allow", KEYS)
@pytest.mark.parametrize("deny", KEYS)
def test_real_database_deny_precedence(
    database, allow, deny
):
    assert strict(
        database, 3, "03", (allow,), (deny,)
    ) is False


@pytest.mark.parametrize("role", ["01", "02", "03"])
@pytest.mark.parametrize("record_id", [6, 100, 999])
def test_unknown_record(database, role, record_id):
    with pytest.raises(StrictAuthorizationError):
        strict(database, record_id, role)


@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_retired_record(database, role):
    database.execute(
        "DELETE FROM records WHERE id=3"
    )

    with pytest.raises(StrictAuthorizationError):
        strict(database, 3, role)


@pytest.mark.parametrize("role", ["01", "02", "03"])
@pytest.mark.parametrize("kind", [None, "", "unknown"])
def test_corrupt_category(database, role, kind):
    database.execute(
        "UPDATE records SET kind=? WHERE id=3",
        (kind,),
    )

    with pytest.raises(StrictAuthorizationError):
        strict(database, 3, role)


@pytest.mark.parametrize("role", ["01", "02", "03"])
@pytest.mark.parametrize("code", [
    None, "", "root-a", "ROOT--A", "ROOT-A-",
])
def test_corrupt_code(database, role, code):
    database.execute(
        "UPDATE records SET code=? WHERE id=3",
        (code,),
    )

    with pytest.raises(StrictAuthorizationError):
        strict(database, 3, role)


@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_missing_branch(database, role):
    database.execute(
        "DELETE FROM records WHERE id=2"
    )

    with pytest.raises(Exception):
        strict(database, 3, role)


@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_duplicate_branch(database, role):
    database.execute("""
        INSERT INTO records(id,code,title,kind)
        VALUES(6,'ROOT-A','Duplicate','topic')
    """)

    database.execute("""
        INSERT INTO record_identity_registry(record_id)
        VALUES(6)
    """)

    with pytest.raises(Exception):
        strict(database, 3, role)


@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_database_failure(database, role):
    database.execute("DROP TABLE records")

    with pytest.raises(Exception):
        strict(database, 3, role)


@pytest.fixture
def atomic_context(database, monkeypatch):
    # Isolate the permission-loading boundary while keeping
    # real SQLite identity and hierarchy operations.
    monkeypatch.setattr(
        engine,
        "load_effective_permission_rules_v9",
        lambda *args, **kwargs: SimpleNamespace(
            role="01",
            individual_rules=(),
            department_rules=(),
        ),
    )

    indexes = database.execute(
        "PRAGMA index_list('records')"
    ).fetchall()

    assert any(
        row[1] == "idx_records_upper_code_kind"
        for row in indexes
    )

    baseline = atomic.atomic_search_with_navigation(
        database,
        "synthetic-admin",
    )

    assert baseline.search.total == 5
    assert len(baseline.search.items) == 5
    assert len(baseline.navigation) == 3

    print("HEALTHY_ATOMIC_FIXTURE: PASS")

    return database


def test_atomic_valid_snapshot(atomic_context):
    result = atomic.atomic_search_with_navigation(
        atomic_context,
        "synthetic-admin",
    )

    assert result.search.total == 5
    assert len(result.search.items) == 5
    assert len(result.navigation) == 3


@pytest.mark.parametrize("record_id", [1, 2, 3, 4, 5])
@pytest.mark.parametrize("limit", [1, 2, 50])
def test_atomic_corrupt_category(
    atomic_context, record_id, limit
):
    atomic_context.execute("SAVEPOINT e3_corruption")
    try:
        atomic_context.execute(
            "UPDATE records SET kind='invalid' WHERE id=?",
            (record_id,),
        )

        with pytest.raises(
            atomic.AtomicSearchError,
            match="Protected search unavailable",
        ):
            atomic.atomic_search_with_navigation(
                atomic_context,
                "synthetic-admin",
                limit=limit,
            )
    finally:
        atomic_context.execute(
            "ROLLBACK TO e3_corruption"
        )
        atomic_context.execute(
            "RELEASE e3_corruption"
        )

    recovered = atomic.atomic_search_with_navigation(
        atomic_context,
        "synthetic-admin",
    )

    assert recovered.search.total == 5
    assert len(recovered.search.items) == 5
    assert len(recovered.navigation) == 3

    print("CORRUPTION_RECOVERY:", record_id, "PASS")


@pytest.mark.parametrize("record_id", [1, 2, 3, 4, 5])
@pytest.mark.parametrize("query", ["", "Document", "absent"])
def test_atomic_corrupt_identity(
    atomic_context, record_id, query
):
    atomic_context.execute("SAVEPOINT e3_corruption")
    try:
        atomic_context.execute(
            """
            DELETE FROM record_identity_registry
            WHERE record_id=?
            """,
            (record_id,),
        )

        with pytest.raises(
            atomic.AtomicSearchError,
            match="Protected search unavailable",
        ):
            atomic.atomic_search_with_navigation(
                atomic_context,
                "synthetic-admin",
                query,
            )
    finally:
        atomic_context.execute(
            "ROLLBACK TO e3_corruption"
        )
        atomic_context.execute(
            "RELEASE e3_corruption"
        )

    recovered = atomic.atomic_search_with_navigation(
        atomic_context,
        "synthetic-admin",
    )

    assert recovered.search.total == 5
    assert len(recovered.search.items) == 5
    assert len(recovered.navigation) == 3

    print("CORRUPTION_RECOVERY:", record_id, "PASS")


@pytest.mark.parametrize("record_id", [1, 2, 3, 4, 5])
def test_atomic_dependency_failure(
    atomic_context, monkeypatch, record_id
):
    from backend.permissions import strict_search_projection as projection

    original = projection.load_record_identity_states

    calls = []
    injected_ids = []

    def fail_selected(connection, identities):

        identities = tuple(identities)
        calls.append(identities)

        if record_id in identities:
            injected_ids.append(record_id)
            raise RuntimeError("PRIVATE FAILURE DETAIL")

        return original(connection, identities)

    monkeypatch.setattr(
        projection,
        "load_record_identity_states",
        fail_selected,
    )

    with pytest.raises(
        atomic.AtomicSearchError
    ) as captured:

        atomic.atomic_search_with_navigation(
            atomic_context,
            "synthetic-admin",
        )

    assert len(calls) == 1
    assert injected_ids == [record_id]

    assert str(captured.value) == (
        "Protected search unavailable"
    )

    assert captured.value.__suppress_context__ is True

    print("IDENTITY_DEPENDENCY_REACHED:", record_id, "PASS")


def test_atomic_normal_denial(
    atomic_context, monkeypatch
):
    monkeypatch.setattr(
        engine,
        "load_effective_permission_rules_v9",
        lambda *args, **kwargs: SimpleNamespace(
            role="03",
            individual_rules=(),
            department_rules=(),
        ),
    )

    result = atomic.atomic_search_with_navigation(
        atomic_context,
        "synthetic-limited",
    )

    assert result.search.total == 0
    assert result.search.items == ()
    assert result.navigation == ()


def test_atomic_normal_empty_query(atomic_context):
    result = atomic.atomic_search_with_navigation(
        atomic_context,
        "synthetic-admin",
        "not-present",
    )

    assert result.search.total == 0
    assert result.search.items == ()
    assert len(result.navigation) == 3


def test_atomic_missing_required_index(atomic_context):

    atomic_context.execute("SAVEPOINT e3_missing_index")

    try:

        atomic_context.execute(
            "DROP INDEX idx_records_upper_code_kind"
        )

        indexes = atomic_context.execute(
            "PRAGMA index_list('records')"
        ).fetchall()

        assert not any(
            row[1] == "idx_records_upper_code_kind"
            for row in indexes
        )

        with pytest.raises(
            atomic.AtomicSearchError
        ) as captured:

            atomic.atomic_search_with_navigation(
                atomic_context,
                "synthetic-admin",
            )

        assert str(captured.value) == (
            "Protected search unavailable"
        )

        assert captured.value.__suppress_context__ is True

    finally:

        atomic_context.execute(
            "ROLLBACK TO e3_missing_index"
        )

        atomic_context.execute(
            "RELEASE e3_missing_index"
        )

    recovered = atomic.atomic_search_with_navigation(
        atomic_context,
        "synthetic-admin",
    )

    assert recovered.search.total == 5
    assert len(recovered.search.items) == 5
    assert len(recovered.navigation) == 3

    print("MISSING_INDEX_FAIL_CLOSED: PASS")
    print("INDEX_RECOVERY: PASS")
