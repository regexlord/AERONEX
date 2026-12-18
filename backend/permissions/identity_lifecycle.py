'''Candidate immutable user identity registry.

Install only inside the future V5 migration transaction.
No session or production route changes are performed here.
'''

from backend.permissions.department_repository import (
    require_write_context,
    DepartmentPersistenceError,
)
from backend.permissions.departments import validate_identity

IDENTITY_LIFECYCLE_VERSION = "1.0.0"


class IdentityLifecycleError(DepartmentPersistenceError):
    pass


def valid_uuid_sql(column):
    return f'''(
        typeof({column})='text'
        AND length({column})=36
        AND instr({column},char(0))=0
        AND substr({column},9,1)='-'
        AND substr({column},14,1)='-'
        AND substr({column},19,1)='-'
        AND substr({column},24,1)='-'
        AND length(replace({column},'-',''))=32
        AND replace({column},'-','')
            NOT GLOB '*[^0-9a-f]*'
        AND {column}!='00000000-0000-0000-0000-000000000000'
    )'''


def install_user_identity_protection(connection):
    require_write_context(connection)

    identities = connection.execute(
        "SELECT user_id FROM users"
    ).fetchall()

    seen = set()

    for row in identities:
        try:
            identity = validate_identity(row[0])
        except (ValueError, TypeError) as error:
            raise IdentityLifecycleError(
                "Invalid existing user identity"
            ) from error

        if identity in seen:
            raise IdentityLifecycleError(
                "Duplicate existing user identity"
            )

        seen.add(identity)

    # Require the production-compatible identity generator.
    generator = connection.execute(
        "SELECT 1 FROM sqlite_master "
        "WHERE type='trigger' "
        "AND name='users_generate_id' "
        "AND tbl_name='users'"
    ).fetchone()

    if generator is None:
        raise IdentityLifecycleError(
            "User identity generator is missing"
        )

    connection.execute(f'''
        CREATE TABLE user_identity_registry (
            user_id TEXT PRIMARY KEY NOT NULL
                CHECK({valid_uuid_sql("user_id")})
        )
    ''')

    connection.executemany(
        "INSERT INTO user_identity_registry(user_id) "
        "VALUES (?)",
        [(identity,) for identity in sorted(seen)],
    )

    statements = (
        '''
        CREATE TRIGGER user_identity_registry_no_update
        BEFORE UPDATE ON user_identity_registry
        BEGIN
            SELECT RAISE(
                ABORT,'Identity history is immutable'
            );
        END
        ''',
        '''
        CREATE TRIGGER user_identity_registry_no_delete
        BEFORE DELETE ON user_identity_registry
        BEGIN
            SELECT RAISE(
                ABORT,'Identity history cannot be deleted'
            );
        END
        ''',
        '''
        CREATE TRIGGER user_identity_registry_no_replace
        BEFORE INSERT ON user_identity_registry
        WHEN EXISTS (
            SELECT 1 FROM user_identity_registry
            WHERE user_id=NEW.user_id
        )
        BEGIN
            SELECT RAISE(
                ABORT,'Identity already registered'
            );
        END
        ''',
        f'''
        CREATE TRIGGER users_identity_insert_guard
        BEFORE INSERT ON users
        BEGIN
            SELECT CASE WHEN EXISTS (
                SELECT 1 FROM users
                WHERE LOWER(name)=LOWER(NEW.name)
                   OR rowid=NEW.rowid
            )
            THEN RAISE(ABORT,'User collision')
            END;

            SELECT CASE WHEN
                NEW.user_id IS NOT NULL
                AND NEW.user_id!=''
                AND (
                    COALESCE(
                        {valid_uuid_sql("NEW.user_id")},0
                    )<>1
                    OR EXISTS (
                        SELECT 1 FROM user_identity_registry
                        WHERE user_id=NEW.user_id
                    )
                )
            THEN RAISE(ABORT,'Invalid or reused identity')
            END;
        END
        ''',
        '''
        CREATE TRIGGER users_identity_register_insert
        AFTER INSERT ON users
        WHEN NEW.user_id IS NOT NULL
             AND NEW.user_id!=''
        BEGIN
            INSERT INTO user_identity_registry(user_id)
            VALUES (NEW.user_id);
        END
        ''',
        f'''
        CREATE TRIGGER users_identity_update_guard
        BEFORE UPDATE ON users
        BEGIN
            SELECT CASE WHEN NEW.rowid IS NOT OLD.rowid
            THEN RAISE(ABORT,'User row identity is immutable')
            END;

            SELECT CASE WHEN EXISTS (
                SELECT 1 FROM users
                WHERE LOWER(name)=LOWER(NEW.name)
                AND rowid<>OLD.rowid
            )
            THEN RAISE(ABORT,'Username collision')
            END;

            SELECT CASE WHEN
                OLD.user_id IS NOT NULL
                AND OLD.user_id!=''
                AND NEW.user_id IS NOT OLD.user_id
            THEN RAISE(ABORT,'User identity is immutable')
            END;

            SELECT CASE WHEN
                (OLD.user_id IS NULL OR OLD.user_id='')
                AND (
                    COALESCE(
                        {valid_uuid_sql("NEW.user_id")},0
                    )<>1
                    OR EXISTS (
                        SELECT 1 FROM user_identity_registry
                        WHERE user_id=NEW.user_id
                    )
                )
            THEN RAISE(ABORT,'Invalid generated identity')
            END;
        END
        ''',
        '''
        CREATE TRIGGER users_identity_register_generated
        AFTER UPDATE OF user_id ON users
        WHEN OLD.user_id IS NULL OR OLD.user_id=''
        BEGIN
            INSERT INTO user_identity_registry(user_id)
            VALUES (NEW.user_id);
        END
        ''',
    )

    for statement in statements:
        connection.execute(statement)


def verify_user_identity_registry(connection):
    if not connection.in_transaction:
        raise IdentityLifecycleError(
            "Active transaction required"
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise IdentityLifecycleError(
            "Foreign key enforcement required"
        )

    invalid = connection.execute(f'''
        SELECT 1 FROM users u
        LEFT JOIN user_identity_registry r
            ON r.user_id=u.user_id
        WHERE r.user_id IS NULL
           OR COALESCE(
               {valid_uuid_sql("u.user_id")},0
           )<>1
        LIMIT 1
    ''').fetchone()

    if invalid is not None:
        raise IdentityLifecycleError(
            "User identity registry mismatch"
        )

    return True
