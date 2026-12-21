from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from backend.database.provider import sqlite3

from test_migration_v5_schema import v4

from backend.database.atomic_migration_v5 import (
    prepare_atomic_v5_candidate,
)

from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)

from backend.permissions.record_identity import (
    record_identity_state,
    verify_record_identity_registry,
)

from backend.permissions.record_id_allocator import (
    create_record_with_identity,
)

from backend.permissions.batch_record_identity_v2 import (
    BATCH_SIZE,
    BatchRecordIdentityError,
    load_record_identity_states,
    validate_record_identity,
)

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)
MAX_ID = 9223372036854775807


@pytest.fixture(params=(0, 1))
def candidate(request):

    generator = v4.__wrapped__(
        SimpleNamespace(param=request.param)
    )

    c = next(generator)

    try:

        c.execute("DELETE FROM user_permissions")

        c.executemany(
            """
            INSERT INTO records
            (
                id,code,title,kind,
                platform,part,restricted
            )
            VALUES (?,'ROOT',?,'document','','',0)
            """,
            (
                (i, "Synthetic " + str(i))
                for i in range(3, 1003)
            ),
        )

        c.commit()
        c.execute("BEGIN IMMEDIATE")

        migration = prepare_atomic_v5_candidate(
            c,
            expected_source_schema_sha256=(
                schema_fingerprint(c)
            ),
            now=NOW,
        )

        assert migration.schema_published is False

        assert c.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0] == 4

        yield c

    finally:

        generator.close()


@pytest.mark.parametrize(
    "record_id",
    (
        None, True, False, 0, -1,
        1.0, "1", "", b"1",
        MAX_ID + 1, [], {},
    ),
)
def test_invalid_identity(record_id):

    with pytest.raises(BatchRecordIdentityError):

        validate_record_identity(record_id)


@pytest.mark.parametrize(
    "record_id",
    (1, 2, 500, 1000, MAX_ID),
)
def test_valid_identity(record_id):

    assert validate_record_identity(
        record_id
    ) == record_id


@pytest.mark.parametrize(
    "collection",
    (
        None, 1, True, "123",
        b"123", {"id": 1},
    ),
)
def test_invalid_collection(candidate, collection):

    with pytest.raises(BatchRecordIdentityError):

        load_record_identity_states(
            candidate,
            collection,
        )


@pytest.mark.parametrize(
    "collection_type",
    (list, tuple, set, frozenset),
)
def test_empty_collection(candidate, collection_type):

    assert load_record_identity_states(
        candidate,
        collection_type(),
    ) == {}


@pytest.mark.parametrize(
    "collection_type",
    (list, tuple, set, frozenset),
)
def test_supported_collections(
    candidate, collection_type
):

    values = collection_type(
        [1, 2, 2, 9999]
    )

    assert load_record_identity_states(
        candidate,
        values,
    ) == {
        1: "ACTIVE",
        2: "ACTIVE",
        9999: "UNKNOWN",
    }


@pytest.mark.parametrize(
    "density",
    (1, 10, 100, 499, 500, 501, 1000),
)
def test_reference_equivalence(candidate, density):

    ids = list(range(1, density + 1))

    expected = {
        record_id: record_identity_state(
            candidate,
            record_id,
        )
        for record_id in ids
    }

    actual = load_record_identity_states(
        candidate,
        ids,
    )

    assert actual == expected
    assert list(actual) == ids


def test_mixed_identity_states(candidate):

    candidate.execute(
        "DELETE FROM records WHERE id IN (3,5,7)"
    )

    ids = [
        1, 2, 3, 4, 5, 6, 7,
        9999, MAX_ID,
    ]

    expected = {
        record_id: record_identity_state(
            candidate,
            record_id,
        )
        for record_id in ids
    }

    assert load_record_identity_states(
        candidate,
        ids,
    ) == expected

    assert expected[1] == "ACTIVE"
    assert expected[3] == "RETIRED"
    assert expected[9999] == "UNKNOWN"
    assert expected[MAX_ID] == "UNKNOWN"


@pytest.mark.parametrize(
    "density,expected_queries",
    (
        (0, 0),
        (1, 1),
        (10, 1),
        (100, 1),
        (499, 1),
        (500, 1),
        (501, 2),
        (1000, 2),
        (1001, 3),
    ),
)
def test_batch_query_count(
    candidate, density, expected_queries
):

    statements = []

    candidate.set_trace_callback(
        statements.append
    )

    try:

        actual = load_record_identity_states(
            candidate,
            list(range(1, density + 1)),
        )

    finally:

        candidate.set_trace_callback(None)

    assert len(actual) == density

    batch_queries = [
        sql for sql in statements
        if sql.lstrip().upper().startswith(
            "WITH REQUESTED"
        )
    ]

    assert len(batch_queries) == expected_queries

    assert len(statements) == (
        expected_queries + 1
    )


def test_duplicate_identities(candidate):

    ids = [2] * 1000 + [1] * 1000

    statements = []

    candidate.set_trace_callback(
        statements.append
    )

    try:

        actual = load_record_identity_states(
            candidate,
            ids,
        )

    finally:

        candidate.set_trace_callback(None)

    assert actual == {
        1: "ACTIVE",
        2: "ACTIVE",
    }

    assert len(statements) == 2


def test_invalid_identity_before_query(candidate):

    statements = []

    candidate.set_trace_callback(
        statements.append
    )

    try:

        with pytest.raises(
            BatchRecordIdentityError
        ):

            load_record_identity_states(
                candidate,
                list(range(1, 1001)) + [True],
            )

    finally:

        candidate.set_trace_callback(None)

    assert not any(
        sql.lstrip().upper().startswith(
            "WITH REQUESTED"
        )
        for sql in statements
    )


def test_retirement_freshness(candidate):

    assert load_record_identity_states(
        candidate, [1002]
    ) == {1002: "ACTIVE"}

    candidate.execute(
        "DELETE FROM records WHERE id=1002"
    )

    assert load_record_identity_states(
        candidate, [1002]
    ) == {1002: "RETIRED"}


def test_retirement_rollback(candidate):

    candidate.execute(
        "SAVEPOINT identity_test"
    )

    candidate.execute(
        "DELETE FROM records WHERE id=1002"
    )

    assert load_record_identity_states(
        candidate, [1002]
    ) == {1002: "RETIRED"}

    candidate.execute(
        "ROLLBACK TO identity_test"
    )

    candidate.execute(
        "RELEASE identity_test"
    )

    assert load_record_identity_states(
        candidate, [1002]
    ) == {1002: "ACTIVE"}


def test_creation_and_retirement(candidate):

    candidate.execute(
        "DELETE FROM records WHERE id=1002"
    )

    new_id = create_record_with_identity(
        candidate,
        code="ROOT",
        title="Replacement document",
        kind="document",
    )

    assert new_id > 1002

    assert load_record_identity_states(
        candidate,
        [1002, new_id],
    ) == {
        1002: "RETIRED",
        new_id: "ACTIVE",
    }

    verify_record_identity_registry(candidate)


def test_creation_rollback(candidate):

    candidate.execute(
        "SAVEPOINT creation_test"
    )

    new_id = create_record_with_identity(
        candidate,
        code="ROOT",
        title="Temporary document",
        kind="document",
    )

    assert load_record_identity_states(
        candidate, [new_id]
    ) == {new_id: "ACTIVE"}

    candidate.execute(
        "ROLLBACK TO creation_test"
    )

    candidate.execute(
        "RELEASE creation_test"
    )

    assert load_record_identity_states(
        candidate, [new_id]
    ) == {new_id: "UNKNOWN"}


def test_retired_identity_cannot_be_reused(candidate):

    candidate.execute(
        "DELETE FROM records WHERE id=1002"
    )

    with pytest.raises(sqlite3.IntegrityError):

        candidate.execute(
            """
            INSERT INTO records
            (
                id,code,title,kind,
                platform,part,restricted
            )
            VALUES
            (1002,'ROOT','Illegal reuse',
             'document','','',0)
            """
        )

    assert load_record_identity_states(
        candidate, [1002]
    ) == {1002: "RETIRED"}


def test_no_transaction(candidate):

    candidate.rollback()

    with pytest.raises(Exception):

        load_record_identity_states(
            candidate, [1]
        )


def test_foreign_keys_disabled(candidate):

    candidate.commit()

    candidate.execute(
        "PRAGMA foreign_keys=OFF"
    )

    candidate.execute("BEGIN")

    with pytest.raises(Exception):

        load_record_identity_states(
            candidate, [1]
        )


def test_temp_shadow_does_not_override_main(candidate):

    candidate.execute(
        """
        CREATE TEMP TABLE records (
            id INTEGER PRIMARY KEY
        )
        """
    )

    candidate.execute(
        """
        CREATE TEMP TABLE record_identity_registry (
            record_id INTEGER PRIMARY KEY
        )
        """
    )

    candidate.execute(
        "INSERT INTO temp.records VALUES (9999)"
    )

    candidate.execute(
        """
        INSERT INTO temp.record_identity_registry
        VALUES (9999)
        """
    )

    assert load_record_identity_states(
        candidate,
        [1, 9999],
    ) == {
        1: "ACTIVE",
        9999: "UNKNOWN",
    }


@pytest.mark.parametrize(
    "corrupt_id",
    (1, 500, 501, 1000),
)
def test_unregistered_active_record(corrupt_id):

    c = sqlite3.connect(":memory:")

    try:

        c.execute("PRAGMA foreign_keys=ON")

        c.execute(
            """
            CREATE TABLE records (
                id INTEGER PRIMARY KEY
            )
            """
        )

        c.execute(
            """
            CREATE TABLE record_identity_registry (
                record_id INTEGER PRIMARY KEY
            )
            """
        )

        c.executemany(
            "INSERT INTO records VALUES (?)",
            (
                (i,)
                for i in range(1, 1001)
            ),
        )

        c.executemany(
            """
            INSERT INTO record_identity_registry
            VALUES (?)
            """,
            (
                (i,)
                for i in range(1, 1001)
                if i != corrupt_id
            ),
        )

        c.commit()
        c.execute("BEGIN")

        with pytest.raises(
            BatchRecordIdentityError
        ):

            load_record_identity_states(
                c,
                list(range(1, 1001)),
            )

    finally:

        c.close()


def test_missing_registry_rejected():

    c = sqlite3.connect(":memory:")

    try:

        c.execute("PRAGMA foreign_keys=ON")

        c.execute(
            """
            CREATE TABLE records (
                id INTEGER PRIMARY KEY
            )
            """
        )

        c.execute("BEGIN")

        with pytest.raises(sqlite3.DatabaseError):

            load_record_identity_states(
                c, [1]
            )

    finally:

        c.close()
