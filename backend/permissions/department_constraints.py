'''Candidate database-level department protection.

Caller owns the transaction.
Must be installed before production V5 activation.
'''

from backend.permissions.department_repository import (
    require_write_context,
)

DEPARTMENT_CONSTRAINT_VERSION = "1.0.0"


def install_department_constraints(connection):
    require_write_context(connection)

    connection.execute('''
        CREATE TRIGGER departments_update_collision_guard
        BEFORE UPDATE OF name_key ON departments
        WHEN EXISTS (
            SELECT 1 FROM departments
            WHERE name_key=NEW.name_key
              AND department_id<>OLD.department_id
        )
        BEGIN
            SELECT RAISE(
                ABORT,'Department name identity collision'
            );
        END
    ''')
