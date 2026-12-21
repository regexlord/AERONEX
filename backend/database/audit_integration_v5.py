from __future__ import annotations

from contextlib import contextmanager

from backend.audit.hash_chain_v5 import (
    AuditIntegrityError,
)

from backend.audit.persistent_chain_v5 import (
    install_persistent_chain,
    append_persistent_event,
    verify_persistent_chain,
    verify_chain_schema,
)

from backend.database.record_protection_v5 import (
    install_record_protection,
    verify_record_protection,
)


def schema_version(connection):
    return connection.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0]


def verify_v5(connection, expected_head=None):

    if not connection.in_transaction:
        raise AuditIntegrityError(
            "Active verification transaction required"
        )

    if schema_version(connection) != 5:
        raise AuditIntegrityError(
            "Schema V5 required"
        )

    verify_record_protection(connection)

    return verify_persistent_chain(
        connection,
        expected_head=expected_head
    )


def migrate_v4_to_v5(connection):

    if not connection.in_transaction:
        raise AuditIntegrityError(
            "Active migration transaction required"
        )

    if schema_version(connection) == 5:
        return verify_v5(connection)

    if schema_version(connection) != 4:
        raise AuditIntegrityError(
            "Unsupported migration source"
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise AuditIntegrityError(
            "Foreign key enforcement required"
        )

    connection.execute(
        "SAVEPOINT ax_v5_migration"
    )

    try:
        install_record_protection(connection)

        result = install_persistent_chain(connection)

        if connection.execute(
            "PRAGMA main.integrity_check"
        ).fetchone()[0] != "ok":
            raise AuditIntegrityError(
                "Database integrity check failed"
            )

        if connection.execute(
            "PRAGMA main.foreign_key_check"
        ).fetchall():
            raise AuditIntegrityError(
                "Foreign key integrity check failed"
            )

        connection.execute(
            "PRAGMA main.user_version=5"
        )

        if verify_v5(connection) != result:
            raise AuditIntegrityError(
                "Migration verification mismatch"
            )

        connection.execute(
            "RELEASE ax_v5_migration"
        )

        return result

    except BaseException:
        connection.execute(
            "ROLLBACK TO ax_v5_migration"
        )

        connection.execute(
            "RELEASE ax_v5_migration"
        )

        raise


@contextmanager
def audit_write_scope(connection, event_id):

    if not connection.in_transaction:
        raise AuditIntegrityError(
            "Active audit transaction required"
        )

    version = schema_version(connection)

    if version not in (4, 5):
        raise AuditIntegrityError(
            "Unsupported audit schema"
        )

    connection.execute(
        "SAVEPOINT ax_v5_audit_write"
    )

    try:
        if version == 5:
            verify_record_protection(connection)
            verify_chain_schema(connection)

        existing = connection.execute(
            "SELECT 1 FROM main.audit_logs "
            "WHERE event_id=?",
            (event_id,)
        ).fetchone()

        if existing is not None:
            raise AuditIntegrityError(
                "Audit event already exists"
            )

        yield connection

        if not connection.in_transaction:
            raise AuditIntegrityError(
                "Audit transaction ownership violated"
            )

        row = connection.execute(
            "SELECT 1 FROM main.audit_logs "
            "WHERE event_id=?",
            (event_id,)
        ).fetchone()

        if row is None:
            raise AuditIntegrityError(
                "Audit event was not persisted"
            )

        if version == 5:
            append_persistent_event(
                connection,
                event_id
            )

        connection.execute(
            "RELEASE ax_v5_audit_write"
        )

    except BaseException:
        if connection.in_transaction:
            connection.execute(
                "ROLLBACK TO ax_v5_audit_write"
            )

            connection.execute(
                "RELEASE ax_v5_audit_write"
            )

        raise
