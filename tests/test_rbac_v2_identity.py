import pytest

from fastapi import HTTPException

from backend.database.provider import sqlite3

from backend.permissions.access import (
    resolve_actor_identity,
    filter_records,
    require_record_access,
)

from backend.permissions.engine import (
    evaluate_record_access,
    matches_branch,
)


pytestmark = [
    pytest.mark.unit,
    pytest.mark.security,
]


@pytest.fixture
def connection():

    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row

    try:

        c.execute("""
            CREATE TABLE users (
                user_id TEXT PRIMARY KEY,
                name TEXT UNIQUE,
                role TEXT,
                digest TEXT
            )
        """)

        c.execute("""
            CREATE TABLE user_permissions (
                user_id TEXT,
                scope TEXT,
                target TEXT
            )
        """)

        c.executemany(
            "INSERT INTO users VALUES (?, ?, ?, ?)",
            [
                ("identity-1", "first", "03", "active"),
                ("identity-2", "second", "03", "active"),
                ("identity-3", "disabled", "03", "!disabled"),
            ]
        )

        c.execute(
            "INSERT INTO user_permissions VALUES (?, ?, ?)",
            ("identity-1", "record", "10")
        )

        yield c

    finally:
        c.close()


RECORD = {
    "id": 10,
    "code": "TEST-01",
    "kind": "document",
}


def test_identity_resolution(connection):

    actor = {
        "user_id": "identity-1",
        "name": "first",
        "role": "03",
    }

    assert resolve_actor_identity(
        connection, actor
    ) == "identity-1"


def test_username_change_preserves_identity(connection):

    actor = {
        "user_id": "identity-1",
        "name": "first",
        "role": "03",
    }

    connection.execute(
        "UPDATE users SET name=? WHERE user_id=?",
        ("renamed", "identity-1")
    )

    assert filter_records(
        connection, actor, [RECORD]
    ) == [RECORD]


def test_reused_username_does_not_inherit_grants(connection):

    connection.execute(
        "UPDATE users SET name=? WHERE user_id=?",
        ("renamed", "identity-1")
    )

    connection.execute(
        "UPDATE users SET name=? WHERE user_id=?",
        ("first", "identity-2")
    )

    actor = {
        "user_id": "identity-2",
        "name": "first",
        "role": "03",
    }

    assert filter_records(
        connection, actor, [RECORD]
    ) == []


def test_username_cannot_override_identity(connection):

    actor = {
        "user_id": "identity-2",
        "name": "first",
        "role": "03",
    }

    assert filter_records(
        connection, actor, [RECORD]
    ) == []

    with pytest.raises(HTTPException) as error:

        require_record_access(
            connection, actor, RECORD
        )

    assert error.value.status_code == 404


@pytest.mark.parametrize(
    "user_id",
    [
        None, "", " ", 1, True,
        [], {}, "missing", "identity-3",
    ],
)
def test_invalid_identity_denied(connection, user_id):

    actor = {
        "user_id": user_id,
        "name": "first",
        "role": "03",
    }

    with pytest.raises(HTTPException) as error:
        resolve_actor_identity(connection, actor)

    assert error.value.status_code == 401


def test_missing_identity_no_username_fallback(connection):

    actor = {
        "name": "first",
        "role": "03",
    }

    with pytest.raises(HTTPException) as error:
        filter_records(connection, actor, [RECORD])

    assert error.value.status_code == 401


def test_stale_role_denied(connection):

    actor = {
        "user_id": "identity-1",
        "name": "first",
        "role": "03",
    }

    connection.execute(
        "UPDATE users SET role=? WHERE user_id=?",
        ("02", "identity-1")
    )

    with pytest.raises(HTTPException) as error:
        resolve_actor_identity(connection, actor)

    assert error.value.status_code == 403


@pytest.mark.parametrize(
    "permissions, expected",
    [
        (set(), False),
        ({("record", "10")}, True),
        ({("record", "11")}, False),
        ({("category", "document")}, True),
        ({("category", "image")}, False),
        ({("branch", "TEST")}, True),
        ({("branch", "TEST-01")}, True),
        ({("branch", "TEST-02")}, False),
        ({("unknown", "10")}, False),
    ],
)
def test_central_engine(permissions, expected):

    assert evaluate_record_access(
        "03", RECORD, permissions
    ) is expected


@pytest.mark.parametrize(
    "permission",
    [
        None, "record", ("record",),
        ("record", "10", "UNKNOWN"),
        ("record", 10),
    ],
)
def test_malformed_permission_denied(permission):

    assert not evaluate_record_access(
        "03", RECORD, [permission]
    )


@pytest.mark.parametrize(
    "code, branch, expected",
    [
        ("TEST-01", "TEST", True),
        ("TEST-01", "TEST-01", True),
        ("TEST-010", "TEST-01", False),
        ("TEST-01-02", "TEST-01", True),
        ("test-01", "TEST", True),
        ("TEST", "", False),
    ],
)
def test_branch_boundary(code, branch, expected):

    assert matches_branch(
        code, branch
    ) is expected


@pytest.mark.parametrize(
    "role",
    ["00", "04", "99", None, ""],
)
def test_unknown_role_cannot_use_grant(role):

    assert not evaluate_record_access(
        role, RECORD, {("record", "10")}
    )
