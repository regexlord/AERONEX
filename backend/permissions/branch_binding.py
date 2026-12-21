'''Candidate immutable branch permission bindings.

Install only on fresh V2 permission tables.
Production authorization integration is separate.
'''

from backend.permissions.model import PermissionOrigin
from backend.permissions.branch_identity import (
    BranchIdentity,
    BranchIdentityError,
    branch_identity_state,
)
from backend.permissions.department_repository import (
    require_write_context,
)
from backend.permissions.rule_loader import require_read_context
from backend.permissions.permission_lifecycle import (
    table_names,
    validate_permission_id,
)

BRANCH_BINDING_VERSION = "1.0.0"

DEFINITIONS = (
    (PermissionOrigin.INDIVIDUAL, "user_id"),
    (PermissionOrigin.DEPARTMENT, "department_id"),
)


def binding_table(origin):
    parent, _ = table_names(origin)
    return parent + "_branch_bindings"


def install_branch_binding_schema(connection):
    require_write_context(connection)

    # Refuse to infer historical branch identities.
    for origin, _ in DEFINITIONS:
        parent, _ = table_names(origin)

        if connection.execute(
            f"SELECT 1 FROM {parent} "
            "WHERE scope='branch' LIMIT 1"
        ).fetchone():
            raise BranchIdentityError(
                "Historical branch grants require explicit migration"
            )

    connection.execute(
        "SELECT record_id FROM record_identity_registry LIMIT 1"
    )

    for origin, subject in DEFINITIONS:
        parent, revocations = table_names(origin)
        binding = binding_table(origin)

        connection.execute(f'''
            CREATE TABLE {binding} (
                permission_id INTEGER PRIMARY KEY,
                record_id INTEGER NOT NULL,
                FOREIGN KEY(permission_id)
                    REFERENCES {parent}(id) ON DELETE RESTRICT,
                FOREIGN KEY(record_id)
                    REFERENCES record_identity_registry(record_id)
                    ON DELETE RESTRICT
            )
        ''')

        connection.execute(f'''
            CREATE INDEX idx_{binding}_record
            ON {binding}(record_id)
        ''')

        connection.execute(f'''
            CREATE TRIGGER {binding}_no_update
            BEFORE UPDATE ON {binding}
            BEGIN
                SELECT RAISE(ABORT,'Branch binding is immutable');
            END
        ''')

        connection.execute(f'''
            CREATE TRIGGER {binding}_no_delete
            BEFORE DELETE ON {binding}
            BEGIN
                SELECT RAISE(ABORT,'Branch binding is protected');
            END
        ''')

        connection.execute(f'''
            CREATE TRIGGER {binding}_insert_guard
            BEFORE INSERT ON {binding}
            BEGIN
                SELECT CASE WHEN EXISTS (
                    SELECT 1 FROM {binding}
                    WHERE permission_id=NEW.permission_id
                ) THEN RAISE(ABORT,'Binding replacement forbidden')
                END;

                SELECT CASE WHEN NOT EXISTS (
                    SELECT 1 FROM {parent} p
                    JOIN records r ON r.id=NEW.record_id
                    WHERE p.id=NEW.permission_id
                      AND p.scope='branch'
                      AND r.kind='topic'
                      AND r.code=p.target
                ) THEN RAISE(ABORT,'Invalid branch binding')
                END;
            END
        ''')

        connection.execute(f'''
            CREATE TRIGGER {parent}_branch_target_guard
            BEFORE INSERT ON {parent}
            WHEN NEW.scope='branch'
            BEGIN
                SELECT CASE WHEN (
                    SELECT COUNT(*) FROM records
                    WHERE UPPER(code)=NEW.target
                      AND kind='topic'
                )<>1
                THEN RAISE(ABORT,'Missing or ambiguous branch')
                END;

                SELECT CASE WHEN NOT EXISTS (
                    SELECT 1 FROM records r
                    JOIN record_identity_registry h
                      ON h.record_id=r.id
                    WHERE r.code=NEW.target
                      AND r.kind='topic'
                )
                THEN RAISE(ABORT,'Unregistered branch')
                END;
            END
        ''')

        connection.execute(f'''
            CREATE TRIGGER {parent}_branch_bind
            AFTER INSERT ON {parent}
            WHEN NEW.scope='branch'
            BEGIN
                INSERT INTO {binding}(permission_id,record_id)
                SELECT NEW.id,r.id FROM records r
                WHERE r.code=NEW.target AND r.kind='topic';
            END
        ''')

        # Preserve renewal checks for category and record rules.
        # For branches, compare immutable target identities.
        connection.execute(
            f"DROP TRIGGER {parent}_renewal_no_overlap"
        )

        connection.execute(f'''
            CREATE TRIGGER {parent}_renewal_no_overlap
            BEFORE INSERT ON {parent}
            WHEN EXISTS (
                SELECT 1 FROM {parent} p
                LEFT JOIN {revocations} v
                  ON v.permission_id=p.id
                LEFT JOIN {binding} b
                  ON b.permission_id=p.id
                WHERE p.{subject}=NEW.{subject}
                  AND p.scope=NEW.scope
                  AND p.target=NEW.target
                  AND p.effect=NEW.effect
                  AND (
                    NEW.scope<>'branch'
                    OR b.record_id IS NULL
                    OR EXISTS (
                        SELECT 1 FROM records r
                        WHERE r.id=b.record_id
                          AND r.code=NEW.target
                          AND r.kind='topic'
                    )
                  )
                  AND (
                    p.created_at>NEW.created_at
                    OR (
                        (p.expires_at IS NULL
                         OR p.expires_at>NEW.created_at)
                        AND
                        (v.revoked_at IS NULL
                         OR v.revoked_at>NEW.created_at)
                    )
                  )
            )
            BEGIN
                SELECT RAISE(ABORT,'Overlapping permission');
            END
        ''')


def load_branch_binding(connection, origin, permission_id):
    require_read_context(connection)
    validate_permission_id(permission_id)

    parent, _ = table_names(origin)
    binding = binding_table(origin)

    row = connection.execute(f'''
        SELECT p.scope,p.target,b.record_id
        FROM {parent} p
        LEFT JOIN {binding} b ON b.permission_id=p.id
        WHERE p.id=?
    ''', (permission_id,)).fetchone()

    if row is None or row[0] != "branch" or row[2] is None:
        raise BranchIdentityError(
            "Missing branch permission binding"
        )

    identity = BranchIdentity(row[2], row[1])

    # Validates live identity or legitimate retirement.
    branch_identity_state(connection, identity)

    return identity
