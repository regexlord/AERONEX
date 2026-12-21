import pytest

from backend.database.provider import sqlite3
from backend.s1000d.revision import (
    require_admin,
    RevisionPermissionError,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.security,
    pytest.mark.s1000d,
]


@pytest.fixture
def identity_db():

    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row

    try:
        connection.execute("""
            CREATE TABLE users (
                user_id TEXT PRIMARY KEY,
                name TEXT UNIQUE,
                role TEXT,
                digest TEXT
            )
        """)

        connection.executemany(
            "INSERT INTO users VALUES (?, ?, ?, ?)",
            [
                ("admin-id", "admin", "01", "active"),
                ("viewer-id", "viewer", "02", "active"),
                ("limited-id", "limited", "03", "active"),
                ("disabled-id", "disabled", "01", "!disabled"),
            ]
        )

        yield connection

    finally:
        connection.close()


def test_valid_admin(identity_db):

    actor = {
        "user_id": "admin-id",
        "role": "01",
        "name": "admin",
    }

    assert require_admin(identity_db, actor) == actor


@pytest.mark.parametrize("actor", [
    None,
    {},
    {"name": "admin", "role": "01"},
    {"user_id": "", "role": "01"},
    {"user_id": None, "role": "01"},
    {"user_id": "missing", "role": "01"},
    {"user_id": "disabled-id", "role": "01"},
    {"user_id": "viewer-id", "role": "02"},
    {"user_id": "limited-id", "role": "03"},
    {"user_id": "viewer-id", "role": "01"},
    {"user_id": "limited-id", "role": "01"},
    {"user_id": "admin-id", "role": "99"},
])
def test_invalid_actor_denied(identity_db, actor):

    before = identity_db.total_changes

    with pytest.raises(RevisionPermissionError):
        require_admin(identity_db, actor)

    assert identity_db.total_changes == before


def test_renamed_admin_preserves_identity(identity_db):

    actor = {
        "user_id": "admin-id",
        "name": "admin",
        "role": "01",
    }

    identity_db.execute(
        "UPDATE users SET name=? WHERE user_id=?",
        ("renamed", "admin-id")
    )

    result = require_admin(identity_db, actor)

    assert result["user_id"] == "admin-id"
    assert result["name"] == "renamed"


def test_reused_username_no_identity_transfer(identity_db):

    identity_db.execute(
        "UPDATE users SET name=? WHERE user_id=?",
        ("renamed", "admin-id")
    )

    identity_db.execute(
        "UPDATE users SET name=? WHERE user_id=?",
        ("admin", "viewer-id")
    )

    actor = {
        "user_id": "viewer-id",
        "name": "admin",
        "role": "01",
    }

    with pytest.raises(RevisionPermissionError):
        require_admin(identity_db, actor)


def test_demoted_admin_denied(identity_db):

    identity_db.execute(
        "UPDATE users SET role=? WHERE user_id=?",
        ("03", "admin-id")
    )

    with pytest.raises(RevisionPermissionError):
        require_admin(identity_db, {
            "user_id": "admin-id",
            "role": "01",
        })


def test_deleted_admin_denied(identity_db):

    identity_db.execute(
        "DELETE FROM users WHERE user_id=?",
        ("admin-id",)
    )

    with pytest.raises(RevisionPermissionError):
        require_admin(identity_db, {
            "user_id": "admin-id",
            "role": "01",
        })


def test_audit_actor_uses_database_username(identity_db):

    actor = {
        "user_id": "admin-id",
        "name": "forged-name",
        "role": "01",
    }

    result = require_admin(identity_db, actor)

    assert result["name"] == "admin"
    assert result["user_id"] == "admin-id"
