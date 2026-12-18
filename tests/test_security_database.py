from backend.database.provider import sqlite3
import json

import pytest

from backend.audit.logger import log_event, safe_snapshot
from backend.database.transactions import write_transaction


pytestmark = [
    pytest.mark.integration,
    pytest.mark.security
]


@pytest.fixture
def audit_environment(isolated_connection):

    connection = isolated_connection

    with write_transaction(connection):
        event_id = log_event(
            connection,
            actor={
                "name": "testadmin",
                "role": "01"
            },
            module="documents",
            action="SECURITY_TEST",
            target_type="record",
            target_id="100",
            details="Original synthetic audit event"
        )


    return connection, event_id


def audit_row(connection, event_id):

    return tuple(connection.execute(
        "SELECT * FROM audit_logs WHERE event_id=?",
        (event_id,)
    ).fetchone())


@pytest.mark.parametrize(
    "column,value",
    [
        ("action", "MODIFIED"),
        ("result", "denied"),
        ("details", "Modified audit details"),
        ("username", "another-user")
    ]
)
def test_audit_update_protection(
    audit_environment, column, value
):

    connection, event_id = audit_environment

    before = audit_row(connection, event_id)

    with pytest.raises(
        sqlite3.IntegrityError,
        match=(
            "^Protected history cannot be modified$"
            if connection.execute(
                "PRAGMA main.user_version"
            ).fetchone()[0] == 5
            else "^Audit records cannot be modified$"
        )
    ):

        connection.execute(
            f"UPDATE audit_logs SET {column}=? "
            "WHERE event_id=?",
            (value, event_id)
        )

    connection.rollback()

    assert audit_row(connection, event_id) == before


def test_audit_delete_protection(audit_environment):

    connection, event_id = audit_environment

    before = audit_row(connection, event_id)

    with pytest.raises(
        sqlite3.IntegrityError,
        match=(
            "^Protected history cannot be deleted$"
            if connection.execute(
                "PRAGMA main.user_version"
            ).fetchone()[0] == 5
            else "^Audit records cannot be deleted$"
        )
    ):

        connection.execute(
            "DELETE FROM audit_logs WHERE event_id=?",
            (event_id,)
        )

    connection.rollback()

    assert audit_row(connection, event_id) == before


def test_bulk_audit_delete_protection(
    audit_environment
):

    connection, event_id = audit_environment

    before = [
        tuple(row)
        for row in connection.execute(
            "SELECT * FROM audit_logs ORDER BY event_id"
        )
    ]

    with pytest.raises(
        sqlite3.IntegrityError,
        match=(
            "^Protected history cannot be deleted$"
            if connection.execute(
                "PRAGMA main.user_version"
            ).fetchone()[0] == 5
            else "^Audit records cannot be deleted$"
        )
    ):

        connection.execute("DELETE FROM audit_logs")

    connection.rollback()

    after = [
        tuple(row)
        for row in connection.execute(
            "SELECT * FROM audit_logs ORDER BY event_id"
        )
    ]

    assert after == before


def test_duplicate_audit_identity_rejected(
    audit_environment
):

    connection, event_id = audit_environment

    before = audit_row(connection, event_id)

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "INSERT INTO audit_logs "
            "(event_id,module,action,result) "
            "VALUES (?,?,?,?)",
            (
                event_id,
                "documents",
                "DUPLICATE",
                "success"
            )
        )

    connection.rollback()

    assert audit_row(connection, event_id) == before


@pytest.mark.parametrize(
    "result",
    ["invalid", "", "SUCCESS", None]
)
def test_audit_result_constraint(
    isolated_connection, result
):

    connection = isolated_connection

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "INSERT INTO audit_logs "
            "(event_id,module,action,result) "
            "VALUES (?,?,?,?)",
            (
                "synthetic-invalid-event",
                "documents",
                "TEST",
                result
            )
        )

    connection.rollback()

    assert connection.execute(
        "SELECT COUNT(*) FROM audit_logs "
        "WHERE event_id=?",
        ("synthetic-invalid-event",)
    ).fetchone()[0] == 0


def get_identity(connection, username):

    return connection.execute(
        "SELECT user_id FROM users WHERE name=?",
        (username,)
    ).fetchone()[0]


def test_duplicate_permission_constraint(
    isolated_connection
):

    connection = isolated_connection

    values = (
        get_identity(connection, "testlimited"),
        "category",
        "document",
        get_identity(connection, "testadmin")
    )

    statement = (
        "INSERT INTO user_permissions "
        "(user_id,scope,target,granted_by) "
        "VALUES (?,?,?,?)"
    )

    connection.execute(statement, values)
    connection.commit()

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(statement, values)

    connection.rollback()

    assert connection.execute(
        "SELECT COUNT(*) FROM user_permissions "
        "WHERE user_id=? AND scope=? AND target=?",
        values[:3]
    ).fetchone()[0] == 1


@pytest.mark.parametrize(
    "scope",
    ["all", "admin", "", None]
)
def test_invalid_permission_scope_constraint(
    isolated_connection, scope
):

    connection = isolated_connection

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "INSERT INTO user_permissions "
            "(user_id,scope,target,granted_by) "
            "VALUES (?,?,?,?)",
            (
                get_identity(connection, "testlimited"),
                scope,
                "document",
                get_identity(connection, "testadmin")
            )
        )

    connection.rollback()

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()


def test_unknown_permission_grantor_rejected(
    isolated_connection
):

    connection = isolated_connection

    assert connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] == 1

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "INSERT INTO user_permissions "
            "(user_id,scope,target,granted_by) "
            "VALUES (?,?,?,?)",
            (
                get_identity(connection, "testlimited"),
                "category",
                "document",
                "nonexistent-grantor"
            )
        )

    connection.rollback()

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()


def test_permission_and_audit_atomic_rollback(
    isolated_connection
):

    connection = isolated_connection

    user_id = get_identity(
        connection, "testlimited"
    )

    before_permissions = connection.execute(
        "SELECT COUNT(*) FROM user_permissions"
    ).fetchone()[0]

    before_audit = connection.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0]

    connection.execute("BEGIN IMMEDIATE")

    connection.execute(
        "INSERT INTO user_permissions "
        "(user_id,scope,target,granted_by) "
        "VALUES (?,?,?,?)",
        (
            user_id,
            "category",
            "document",
            get_identity(connection, "testadmin")
        )
    )

    event_id = log_event(
        connection,
        actor={
            "name": "testadmin",
            "role": "01"
        },
        module="permissions",
        action="SECURITY_TRANSACTION_TEST"
    )

    assert connection.in_transaction

    connection.rollback()

    assert not connection.in_transaction

    assert connection.execute(
        "SELECT COUNT(*) FROM user_permissions"
    ).fetchone()[0] == before_permissions

    assert connection.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0] == before_audit

    assert connection.execute(
        "SELECT COUNT(*) FROM audit_logs "
        "WHERE event_id=?",
        (event_id,)
    ).fetchone()[0] == 0

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()


def test_nested_sensitive_snapshot_excluded():

    result = safe_snapshot({
        "name": "synthetic-user",
        "title": {
            "password": "SECRET_MARKER"
        },
        "department": [
            "SECRET_MARKER"
        ],
        "password": "SECRET_MARKER",
        "digest": "SECRET_MARKER",
        "salt": "SECRET_MARKER",
        "token": "SECRET_MARKER",
        "active": True
    })

    assert json.loads(result) == {
        "name": "synthetic-user",
        "active": True
    }

    assert "SECRET_MARKER" not in result


def test_s1000d_orphan_revision_rejected(
    isolated_connection
):

    connection = isolated_connection

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "INSERT INTO s1000d_revisions "
            "(id,module_id,issue_number,language,"
            "country,title,xml_content,checksum) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                "synthetic-revision",
                "nonexistent-module",
                "001",
                "en",
                "US",
                "Synthetic revision",
                b"<dmodule/>",
                "synthetic-checksum"
            )
        )

    connection.rollback()

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()


def test_s1000d_orphan_validation_rejected(
    isolated_connection
):

    connection = isolated_connection

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute(
            "INSERT INTO s1000d_validation "
            "(id,revision_id,validation_type,result) "
            "VALUES (?,?,?,?)",
            (
                "synthetic-validation",
                "nonexistent-revision",
                "xsd",
                "passed"
            )
        )

    connection.rollback()

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()


def test_database_integrity_after_rejected_mutations(
    audit_environment
):

    connection, event_id = audit_environment

    before = audit_row(connection, event_id)

    for statement in (
        "DELETE FROM audit_logs WHERE event_id=?",
        "UPDATE audit_logs SET details='changed' "
        "WHERE event_id=?"
    ):

        with pytest.raises(sqlite3.IntegrityError):

            connection.execute(statement, (event_id,))

        connection.rollback()

    assert audit_row(connection, event_id) == before

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()
