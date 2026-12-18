'''Candidate immutable record identity registry.

Record IDs are never reused after a committed insertion.
Branch codes remain reusable with a different record ID.

Branch permission identity binding is a separate layer.
Caller owns the migration transaction.
'''

from backend.permissions.department_repository import (
    require_write_context,
)
from backend.permissions.rule_loader import (
    require_read_context,
)
from backend.permissions.identity_lifecycle import (
    IdentityLifecycleError,
)
from backend.permissions.database_authorization import (
    valid_record_id,
)

RECORD_IDENTITY_VERSION = "1.0.0"


def install_record_identity_protection(connection):
    require_write_context(connection)

    columns = connection.execute(
        "PRAGMA table_info(records)"
    ).fetchall()

    primary_keys = [
        row for row in columns if row[5]
    ]

    if (
        len(primary_keys) != 1
        or primary_keys[0][1] != "id"
        or primary_keys[0][2].upper() != "INTEGER"
    ):
        raise IdentityLifecycleError(
            "Expected INTEGER PRIMARY KEY record identity"
        )

    identities = connection.execute(
        "SELECT id FROM records ORDER BY id"
    ).fetchall()

    for row in identities:
        if not valid_record_id(row[0]):
            raise IdentityLifecycleError(
                "Invalid existing record identity"
            )

    connection.execute('''
        CREATE TABLE record_identity_registry (
            record_id INTEGER PRIMARY KEY
                CHECK(
                    typeof(record_id)='integer'
                    AND record_id>0
                )
        )
    ''')

    connection.executemany(
        "INSERT INTO record_identity_registry(record_id) "
        "VALUES (?)",
        [(row[0],) for row in identities],
    )

    statements = (
        '''
        CREATE TRIGGER record_identity_registry_no_update
        BEFORE UPDATE ON record_identity_registry
        BEGIN
            SELECT RAISE(
                ABORT,'Record identity history is immutable'
            );
        END
        ''',
        '''
        CREATE TRIGGER record_identity_registry_no_delete
        BEFORE DELETE ON record_identity_registry
        BEGIN
            SELECT RAISE(
                ABORT,'Record identity history cannot be deleted'
            );
        END
        ''',
        '''
        CREATE TRIGGER record_identity_registry_no_replace
        BEFORE INSERT ON record_identity_registry
        WHEN EXISTS (
            SELECT 1 FROM record_identity_registry
            WHERE record_id=NEW.record_id
        )
        BEGIN
            SELECT RAISE(
                ABORT,'Record identity already registered'
            );
        END
        ''',
        '''
        CREATE TRIGGER records_identity_insert_guard
        BEFORE INSERT ON records
        WHEN EXISTS (
            SELECT 1 FROM record_identity_registry
            WHERE record_id=NEW.id
        )
        BEGIN
            SELECT RAISE(
                ABORT,'Record identity reuse prohibited'
            );
        END
        ''',
        '''
        CREATE TRIGGER records_identity_register
        AFTER INSERT ON records
        BEGIN
            SELECT CASE WHEN
                typeof(NEW.id)<>'integer' OR NEW.id<=0
            THEN RAISE(ABORT,'Invalid record identity')
            END;

            SELECT CASE WHEN EXISTS (
                SELECT 1 FROM record_identity_registry
                WHERE record_id=NEW.id
            )
            THEN RAISE(ABORT,'Record identity reuse prohibited')
            END;

            INSERT INTO record_identity_registry(record_id)
            VALUES (NEW.id);
        END
        ''',
        '''
        CREATE TRIGGER records_identity_update_guard
        BEFORE UPDATE ON records
        WHEN NEW.id IS NOT OLD.id
        BEGIN
            SELECT RAISE(
                ABORT,'Record identity is immutable'
            );
        END
        ''',
    )

    for statement in statements:
        connection.execute(statement)


def verify_record_identity_registry(connection):
    require_read_context(connection)

    invalid = connection.execute('''
        SELECT 1
        FROM records r
        LEFT JOIN record_identity_registry h
            ON h.record_id=r.id
        WHERE h.record_id IS NULL
           OR typeof(r.id)<>'integer'
           OR r.id<=0
        LIMIT 1
    ''').fetchone()

    if invalid is not None:
        raise IdentityLifecycleError(
            "Record identity registry mismatch"
        )

    return True


def record_identity_state(connection, record_id):
    require_read_context(connection)

    if not valid_record_id(record_id):
        raise IdentityLifecycleError(
            "Invalid record identity"
        )

    row = connection.execute('''
        SELECT
            EXISTS(
                SELECT 1 FROM record_identity_registry
                WHERE record_id=?
            ),
            EXISTS(
                SELECT 1 FROM records WHERE id=?
            )
    ''', (record_id, record_id)).fetchone()

    registered, active = row

    if active and not registered:
        raise IdentityLifecycleError(
            "Unregistered active record"
        )

    if active:
        return "ACTIVE"

    if registered:
        return "RETIRED"

    return "UNKNOWN"
