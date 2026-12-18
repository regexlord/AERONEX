'''Candidate append-only permission revocation storage.

Requires caller-owned transactions and authenticated administrator
identity. Not installed in production and not yet used by the
production authorization engine.
'''

from dataclasses import dataclass
from datetime import datetime

from backend.permissions.model import PermissionOrigin
from backend.permissions.departments import validate_identity
from backend.permissions.department_repository import (
    require_write_context,
    require_admin_identity,
    DepartmentPersistenceError,
)
from backend.permissions.permission_metadata import (
    PermissionMetadata,
    revoke_permission_metadata,
)
from backend.permissions.rule_loader import require_read_context

PERMISSION_LIFECYCLE_VERSION = "1.0.0"


class PermissionLifecycleError(DepartmentPersistenceError):
    pass


TABLES = {
    PermissionOrigin.INDIVIDUAL: (
        "individual_permissions_v2",
        "individual_permission_revocations",
    ),
    PermissionOrigin.DEPARTMENT: (
        "department_permissions",
        "department_permission_revocations",
    ),
}


@dataclass(frozen=True, slots=True)
class PermissionRevocation:
    permission_id: int
    origin: PermissionOrigin
    revoked_by: str
    revoked_at: datetime
    reason: str


def table_names(origin):
    if type(origin) is not PermissionOrigin:
        raise ValueError("Invalid permission origin")

    return TABLES[origin]


def validate_permission_id(permission_id):
    if (
        type(permission_id) is not int
        or not 0<permission_id<=9223372036854775807
    ):
        raise ValueError("Invalid permission identity")

    return permission_id


def timestamp(value):
    return value.isoformat(timespec="microseconds")


def install_permission_lifecycle_schema(connection):
    require_write_context(connection)

    for parent,table in TABLES.values():
        connection.execute(f'''
            CREATE TABLE {table} (
                permission_id INTEGER PRIMARY KEY,
                revoked_by TEXT NOT NULL,
                revoked_at TEXT NOT NULL,
                reason TEXT NOT NULL
                    CHECK(length(trim(reason)) BETWEEN 1 AND 2000),
                FOREIGN KEY(permission_id)
                    REFERENCES {parent}(id) ON DELETE RESTRICT,
                FOREIGN KEY(revoked_by)
                    REFERENCES users(user_id) ON DELETE RESTRICT
            )
        ''')

        connection.execute(f'''
            CREATE INDEX idx_{table}_actor
            ON {table}(revoked_by)
        ''')

        connection.execute(f'''
            CREATE TRIGGER {table}_no_update
            BEFORE UPDATE ON {table}
            BEGIN
                SELECT RAISE(ABORT,'Revocation is immutable');
            END
        ''')

        connection.execute(f'''
            CREATE TRIGGER {table}_no_delete
            BEFORE DELETE ON {table}
            BEGIN
                SELECT RAISE(ABORT,'Revocation history protected');
            END
        ''')

        connection.execute(f'''
            CREATE TRIGGER {table}_no_replace
            BEFORE INSERT ON {table}
            WHEN EXISTS (
                SELECT 1 FROM {table}
                WHERE permission_id=NEW.permission_id
            )
            BEGIN
                SELECT RAISE(ABORT,'Permission already revoked');
            END
        ''')

        connection.execute(f'''
            CREATE TRIGGER {table}_creation_boundary
            BEFORE INSERT ON {table}
            WHEN EXISTS (
                SELECT 1 FROM {parent}
                WHERE id=NEW.permission_id
                AND created_at>NEW.revoked_at
            )
            BEGIN
                SELECT RAISE(ABORT,'Revocation before creation');
            END
        ''')

    connection.execute('''
        CREATE TRIGGER department_permissions_no_delete
        BEFORE DELETE ON department_permissions
        BEGIN
            SELECT RAISE(ABORT,'Permission history protected');
        END
    ''')


def load_permission_metadata(connection, origin, permission_id):
    require_read_context(connection)
    validate_permission_id(permission_id)

    parent,table = table_names(origin)

    row = connection.execute(f'''
        SELECT p.granted_by,p.reason,p.description,
               p.created_at,p.expires_at,
               r.revoked_at,r.revoked_by,r.reason
        FROM {parent} p
        LEFT JOIN {table} r ON r.permission_id=p.id
        WHERE p.id=?
    ''',(permission_id,)).fetchone()

    if row is None:
        raise PermissionLifecycleError("Permission not found")

    try:
        metadata = PermissionMetadata(
            granted_by=row[0],
            reason=row[1],
            description=row[2],
            created_at=datetime.fromisoformat(row[3]),
            expires_at=(
                None if row[4] is None
                else datetime.fromisoformat(row[4])
            ),
            revoked_at=(
                None if row[5] is None
                else datetime.fromisoformat(row[5])
            ),
            revoked_by=row[6],
            revoke_reason=row[7],
        )

        for raw,parsed in (
            (row[3],metadata.created_at),
            (row[4],metadata.expires_at),
            (row[5],metadata.revoked_at),
        ):
            if raw is not None and raw!=timestamp(parsed):
                raise ValueError("Noncanonical timestamp")

        return metadata

    except (ValueError,TypeError,OverflowError) as exc:
        raise PermissionLifecycleError(
            "Corrupt lifecycle metadata"
        ) from exc


def revoke_permission(
    connection,
    actor_id,
    origin,
    permission_id,
    *,
    reason,
    now=None,
):
    require_admin_identity(connection,actor_id)
    validate_identity(actor_id)
    validate_permission_id(permission_id)

    parent,table = table_names(origin)

    metadata = load_permission_metadata(
        connection,origin,permission_id
    )

    updated = revoke_permission_metadata(
        metadata,
        actor_id,
        reason=reason,
        now=now,
    )

    connection.execute(f'''
        INSERT INTO {table}
        (permission_id,revoked_by,revoked_at,reason)
        VALUES (?,?,?,?)
    ''',(
        permission_id,
        updated.revoked_by,
        timestamp(updated.revoked_at),
        updated.revoke_reason,
    ))

    return PermissionRevocation(
        permission_id=permission_id,
        origin=origin,
        revoked_by=updated.revoked_by,
        revoked_at=updated.revoked_at,
        reason=updated.revoke_reason,
    )
