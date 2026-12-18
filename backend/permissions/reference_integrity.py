from backend.permissions.department_repository import (
    require_write_context,
    DepartmentPersistenceError,
)
from backend.permissions.model import PermissionOrigin
from backend.permissions.permission_lifecycle import (
    table_names,
    load_permission_metadata,
)
from backend.permissions.branch_binding import (
    binding_table,
    load_branch_binding,
)
from backend.permissions.target_constraints import (
    verify_existing_targets,
)
from backend.permissions.record_identity import (
    verify_record_identity_registry,
)

REFERENCE_INTEGRITY_VERSION = "1.0.0"


class ReferenceIntegrityError(DepartmentPersistenceError):
    pass


def verify_permission_references(connection):
    require_write_context(connection)

    try:
        violations = connection.execute(
            "PRAGMA main.foreign_key_check"
        ).fetchall()

        if violations:
            raise ReferenceIntegrityError(
                "Foreign key violation detected"
            )

        verify_record_identity_registry(connection)
        verify_existing_targets(connection)

        for origin in (
            PermissionOrigin.INDIVIDUAL,
            PermissionOrigin.DEPARTMENT,
        ):
            parent, revocations = table_names(origin)
            bindings = binding_table(origin)

            invalid = connection.execute(f'''
                SELECT p.id
                FROM {parent} p
                LEFT JOIN {bindings} b
                  ON b.permission_id=p.id
                WHERE (
                    p.scope='branch'
                    AND b.permission_id IS NULL
                ) OR (
                    p.scope<>'branch'
                    AND b.permission_id IS NOT NULL
                )
                LIMIT 1
            ''').fetchone()

            if invalid is not None:
                raise ReferenceIntegrityError(
                    "Invalid branch binding relationship"
                )

            rows = connection.execute(f'''
                SELECT id,scope
                FROM {parent}
                ORDER BY id
            ''').fetchall()

            for permission_id, scope in rows:
                load_permission_metadata(
                    connection, origin, permission_id
                )

                if scope == "branch":
                    load_branch_binding(
                        connection, origin, permission_id
                    )

        return True

    except ReferenceIntegrityError:
        raise

    except Exception as exc:
        raise ReferenceIntegrityError(
            "Permission reference verification failed"
        ) from exc
