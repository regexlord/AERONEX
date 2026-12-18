from __future__ import annotations

from backend.audit.hash_chain_v5 import (
    AUDIT_COLUMNS,
    GENESIS,
    AuditIntegrityError,
    build_chain,
    event_digest,
    read_audit_records,
    verify_chain,
)

TABLE = "audit_chain_v5"

DDL = '''
CREATE TABLE main.audit_chain_v5 (
    sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
    event_id TEXT NOT NULL UNIQUE,
    previous_digest TEXT NOT NULL
        CHECK(length(previous_digest)=64),
    digest TEXT NOT NULL
        CHECK(length(digest)=64),
    FOREIGN KEY(event_id)
        REFERENCES audit_logs(event_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT
)
'''

TRIGGERS = {
    "ax_v5_chain_no_update": '''
        CREATE TRIGGER main.ax_v5_chain_no_update
        BEFORE UPDATE ON audit_chain_v5
        BEGIN
            SELECT RAISE(ABORT, 'Audit chain is append-only');
        END
    ''',
    "ax_v5_chain_no_delete": '''
        CREATE TRIGGER main.ax_v5_chain_no_delete
        BEFORE DELETE ON audit_chain_v5
        BEGIN
            SELECT RAISE(ABORT, 'Audit chain is append-only');
        END
    ''',
    "ax_v5_chain_no_replace": '''
        CREATE TRIGGER main.ax_v5_chain_no_replace
        BEFORE INSERT ON audit_chain_v5
        WHEN EXISTS (
            SELECT 1 FROM audit_chain_v5
            WHERE sequence=NEW.sequence
               OR event_id=NEW.event_id
        )
        BEGIN
            SELECT RAISE(ABORT, 'Audit chain replacement denied');
        END
    ''',
    "ax_v5_chain_sequence": '''
        CREATE TRIGGER main.ax_v5_chain_sequence
        BEFORE INSERT ON audit_chain_v5
        WHEN NEW.sequence != (
            SELECT COALESCE(MAX(sequence),0)+1
            FROM audit_chain_v5
        )
        OR NEW.previous_digest != COALESCE(
            (
                SELECT digest FROM audit_chain_v5
                ORDER BY sequence DESC LIMIT 1
            ),
            '0000000000000000000000000000000000000000000000000000000000000000'
        )
        BEGIN
            SELECT RAISE(ABORT, 'Invalid audit chain sequence');
        END
    '''
}


def _normalize(sql):
    return " ".join(
        sql.replace("CREATE TABLE main.", "CREATE TABLE ", 1)
           .replace("CREATE TRIGGER main.", "CREATE TRIGGER ", 1)
           .split()
    )


def _require_transaction(connection):
    if not connection.in_transaction:
        raise AuditIntegrityError("Active transaction required")


def _schema_sql(connection, kind, name):
    row = connection.execute(
        "SELECT sql FROM main.sqlite_schema "
        "WHERE type=? AND name=?",
        (kind, name)
    ).fetchone()

    return None if row is None else row[0]


def verify_chain_schema(connection):
    sql = _schema_sql(connection, "table", TABLE)

    if sql is None or _normalize(sql) != _normalize(DDL):
        raise AuditIntegrityError("Audit chain schema mismatch")

    for name, expected in TRIGGERS.items():
        sql = _schema_sql(connection, "trigger", name)

        if sql is None or _normalize(sql) != _normalize(expected):
            raise AuditIntegrityError("Audit chain trigger mismatch")

    return True


def read_entries(connection):
    return connection.execute(
        "SELECT sequence,event_id,previous_digest,digest "
        "FROM main.audit_chain_v5 ORDER BY sequence"
    )


def verify_persistent_chain(connection, expected_head=None):
    _require_transaction(connection)
    verify_chain_schema(connection)

    audit_count = connection.execute(
        "SELECT COUNT(*) FROM main.audit_logs"
    ).fetchone()[0]

    columns = ", ".join("a." + name for name in AUDIT_COLUMNS)

    rows = connection.execute(
        f"SELECT {columns} FROM main.audit_chain_v5 AS c "
        "JOIN main.audit_logs AS a ON a.event_id=c.event_id "
        "ORDER BY c.sequence"
    )

    records = (dict(zip(AUDIT_COLUMNS, row)) for row in rows)

    count, head = verify_chain(
        records,
        read_entries(connection),
        expected_head=expected_head
    )

    if count != audit_count:
        raise AuditIntegrityError("Unchained audit records detected")

    return count, head


def install_persistent_chain(connection):
    _require_transaction(connection)

    connection.execute("SAVEPOINT ax_install_audit_chain")

    try:
        existing = _schema_sql(connection, "table", TABLE)

        if existing is not None:
            result = verify_persistent_chain(connection)
        else:
            connection.execute(DDL)

            for sql in TRIGGERS.values():
                connection.execute(sql)

            connection.executemany(
                "INSERT INTO main.audit_chain_v5 "
                "(sequence,event_id,previous_digest,digest) "
                "VALUES (?,?,?,?)",
                build_chain(read_audit_records(connection))
            )

            result = verify_persistent_chain(connection)

        connection.execute("RELEASE ax_install_audit_chain")

        return result

    except BaseException:
        connection.execute("ROLLBACK TO ax_install_audit_chain")
        connection.execute("RELEASE ax_install_audit_chain")
        raise


def append_persistent_event(connection, event_id):
    _require_transaction(connection)
    verify_chain_schema(connection)

    columns = ", ".join(AUDIT_COLUMNS)

    row = connection.execute(
        f"SELECT {columns} FROM main.audit_logs WHERE event_id=?",
        (event_id,)
    ).fetchone()

    if row is None:
        raise AuditIntegrityError("Audit event unavailable")

    record = dict(zip(AUDIT_COLUMNS, row))

    tail = connection.execute(
        "SELECT sequence,digest FROM main.audit_chain_v5 "
        "ORDER BY sequence DESC LIMIT 1"
    ).fetchone()

    sequence = 1 if tail is None else tail[0] + 1
    previous = GENESIS if tail is None else tail[1]

    digest = event_digest(previous, sequence, record)

    connection.execute(
        "INSERT INTO main.audit_chain_v5 "
        "(sequence,event_id,previous_digest,digest) "
        "VALUES (?,?,?,?)",
        (sequence, event_id, previous, digest)
    )

    return sequence, digest
