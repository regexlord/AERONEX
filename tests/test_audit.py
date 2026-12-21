
from backend.database.provider import sqlite3
import json
import pytest

from backend.audit.logger import (
    log_event,
    safe_snapshot
)


@pytest.fixture
def connection():

    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row

    c.execute("""
        CREATE TABLE users (
            name TEXT PRIMARY KEY,
            role TEXT,
            user_id TEXT
        )
    """)

    c.execute("""
        CREATE TABLE audit_logs (
            event_id TEXT PRIMARY KEY,
            timestamp TEXT,
            user_id TEXT,
            username TEXT,
            role TEXT,
            module TEXT,
            action TEXT,
            target_type TEXT,
            target_id TEXT,
            old_value TEXT,
            new_value TEXT,
            result TEXT,
            details TEXT
        )
    """)

    c.execute(
        "INSERT INTO users VALUES (?,?,?)",
        ("testadmin", "01", "test-user-id")
    )

    yield c
    c.close()


def test_audit_event(connection):

    event_id = log_event(
        connection,
        actor={"name": "testadmin", "role": "01"},
        module="authentication",
        action="login"
    )

    row = connection.execute(
        "SELECT * FROM audit_logs WHERE event_id=?",
        (event_id,)
    ).fetchone()

    assert row["username"] == "testadmin"
    assert row["user_id"] == "test-user-id"
    assert row["role"] == "01"
    assert row["result"] == "success"


def test_unique_event_ids(connection):

    a = log_event(
        connection,
        module="test",
        action="test"
    )

    b = log_event(
        connection,
        module="test",
        action="test"
    )

    assert a != b


def test_sensitive_fields_removed():

    result = json.loads(safe_snapshot({
        "name": "testuser",
        "password": "secret",
        "digest": "secret",
        "salt": "secret",
        "token": "secret"
    }))

    assert result == {"name": "testuser"}


def test_old_new_values(connection):

    log_event(
        connection,
        module="users",
        action="edit",
        old_value={"department": "Engineering"},
        new_value={"department": "Maintenance"}
    )

    row = connection.execute(
        "SELECT * FROM audit_logs"
    ).fetchone()

    assert json.loads(row["old_value"]) == {
        "department": "Engineering"
    }

    assert json.loads(row["new_value"]) == {
        "department": "Maintenance"
    }


def test_denied_event(connection):

    log_event(
        connection,
        module="permissions",
        action="access",
        result="denied"
    )

    row = connection.execute(
        "SELECT result FROM audit_logs"
    ).fetchone()

    assert row[0] == "denied"


def test_invalid_result(connection):

    with pytest.raises(ValueError):

        log_event(
            connection,
            module="test",
            action="test",
            result="invalid"
        )


def test_utc_timestamp(connection):

    log_event(
        connection,
        module="test",
        action="test"
    )

    row = connection.execute(
        "SELECT timestamp FROM audit_logs"
    ).fetchone()

    assert row[0].endswith("Z")


def test_transaction_rollback(connection):

    connection.commit()

    log_event(
        connection,
        module="test",
        action="rollback"
    )

    connection.rollback()

    count = connection.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0]

    assert count == 0
