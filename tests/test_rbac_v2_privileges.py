import pytest

from fastapi import HTTPException
from backend.database.provider import sqlite3

from backend.permissions.access import (
    filter_records,
    require_record_access,
    resolve_actor_identity,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.security,
]

RECORD = {
    "id": 10,
    "code": "TEST-01",
    "kind": "document",
}


@pytest.fixture
def connection():

    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row

    try:

        c.execute("""
            CREATE TABLE users (
                user_id TEXT PRIMARY KEY,
                name TEXT,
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
                ("admin-id", "admin", "01", "active"),
                ("viewer-id", "viewer", "02", "active"),
                ("limited-id", "limited", "03", "active"),
                ("disabled-id", "disabled", "01", "!disabled"),
                ("invalid-id", "invalid", "99", "active"),
            ]
        )

        yield c

    finally:
        c.close()


@pytest.mark.parametrize(
    "user_id, role",
    [
        ("admin-id", "01"),
        ("viewer-id", "02"),
    ]
)
def test_valid_full_read_identity(connection, user_id, role):

    actor = {"user_id": user_id, "role": role}

    assert filter_records(
        connection, actor, [RECORD]
    ) == [RECORD]

    require_record_access(connection, actor, RECORD)


@pytest.mark.parametrize("role", ["01", "02"])
@pytest.mark.parametrize(
    "user_id",
    [None, "", "missing", "disabled-id"]
)
@pytest.mark.parametrize("direct_file", [True, False])
def test_invalid_full_read_identity(
    connection, role, user_id, direct_file
):

    actor = {"user_id": user_id, "role": role}

    with pytest.raises(HTTPException) as error:

        if direct_file:
            require_record_access(connection, actor, RECORD)
        else:
            filter_records(connection, actor, [RECORD])

    assert error.value.status_code == 401


@pytest.mark.parametrize(
    "user_id, claimed_role",
    [
        ("limited-id", "01"),
        ("limited-id", "02"),
        ("viewer-id", "01"),
        ("admin-id", "02"),
    ]
)
@pytest.mark.parametrize("direct_file", [True, False])
def test_forged_role_denied(
    connection, user_id, claimed_role, direct_file
):

    actor = {
        "user_id": user_id,
        "role": claimed_role,
    }

    with pytest.raises(HTTPException) as error:

        if direct_file:
            require_record_access(connection, actor, RECORD)
        else:
            filter_records(connection, actor, [RECORD])

    assert error.value.status_code == 403


@pytest.mark.parametrize("role", ["01", "02"])
def test_missing_identity_no_full_read(connection, role):

    actor = {"name": "admin", "role": role}

    with pytest.raises(HTTPException) as error:
        filter_records(connection, actor, [RECORD])

    assert error.value.status_code == 401


@pytest.mark.parametrize("role", ["01", "02"])
def test_demoted_account_denied(connection, role):

    actor = {"user_id": "admin-id", "role": role}

    connection.execute(
        "UPDATE users SET role=? WHERE user_id=?",
        ("03", "admin-id")
    )

    with pytest.raises(HTTPException) as error:
        require_record_access(connection, actor, RECORD)

    assert error.value.status_code == 403


def test_invalid_database_role_denied(connection):

    actor = {
        "user_id": "invalid-id",
        "role": "99",
    }

    with pytest.raises(HTTPException) as error:
        resolve_actor_identity(connection, actor)

    assert error.value.status_code == 403
