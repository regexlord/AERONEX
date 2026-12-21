
from datetime import datetime, timezone

from backend.operations.approval_policy import (
    ApprovalGrant,
    valid_identity,
    valid_reason,
    grant_is_valid,
)

from backend.permissions.department_association import (
    DepartmentAssociationError,
    get_effective_department_id,
)

from backend.permissions.session_bound_permissions import (
    _authorized_write,
)

from backend.audit.logger import log_event

VERSION = "1.0.0"

TABLES = {
    "ax_approval_grants": '''
        CREATE TABLE main.ax_approval_grants (
            id TEXT PRIMARY KEY NOT NULL,
            actor_id TEXT NOT NULL
                REFERENCES users(user_id) ON DELETE RESTRICT,
            department_id TEXT NOT NULL
                REFERENCES departments(department_id)
                ON DELETE RESTRICT,
            action TEXT NOT NULL
                CHECK(action IN ('APPROVED','REJECTED')),
            effect TEXT NOT NULL
                CHECK(effect IN ('ALLOW','DENY')),
            granted_by TEXT NOT NULL
                REFERENCES users(user_id) ON DELETE RESTRICT,
            reason TEXT NOT NULL
                CHECK(length(trim(reason)) BETWEEN 1 AND 1000
                      AND instr(reason,char(0))=0),
            created_at TEXT NOT NULL,
            starts_at TEXT NOT NULL,
            expires_at TEXT,
            CHECK(actor_id<>granted_by),
            CHECK(starts_at>=created_at),
            CHECK(expires_at IS NULL OR expires_at>starts_at)
        ) STRICT
    ''',
    "ax_approval_grant_revocations": '''
        CREATE TABLE main.ax_approval_grant_revocations (
            grant_id TEXT PRIMARY KEY NOT NULL
                REFERENCES ax_approval_grants(id)
                ON DELETE RESTRICT,
            revoked_by TEXT NOT NULL
                REFERENCES users(user_id) ON DELETE RESTRICT,
            revoked_at TEXT NOT NULL,
            reason TEXT NOT NULL
                CHECK(length(trim(reason)) BETWEEN 1 AND 1000
                      AND instr(reason,char(0))=0)
        ) STRICT
    ''',
}

OBJECTS = dict(TABLES)

OBJECTS["ax_approval_grants_lookup"] = '''
    CREATE INDEX main.ax_approval_grants_lookup
    ON ax_approval_grants(actor_id,department_id,action)
'''

for table, key in (
    ("ax_approval_grants", "id"),
    ("ax_approval_grant_revocations", "grant_id"),
):
    for operation in ("UPDATE", "DELETE"):
        name = table + "_no_" + operation.lower()

        OBJECTS[name] = f'''
            CREATE TRIGGER main.{name}
            BEFORE {operation} ON {table}
            BEGIN
                SELECT RAISE(ABORT,
                    'Approval grant history is immutable');
            END
        '''

    name = table + "_no_replace"

    OBJECTS[name] = f'''
        CREATE TRIGGER main.{name}
        BEFORE INSERT ON {table}
        WHEN EXISTS (
            SELECT 1 FROM {table}
            WHERE {key}=NEW.{key}
               OR rowid=NEW.rowid
        )
        BEGIN
            SELECT RAISE(ABORT,
                'Approval grant replacement denied');
        END
    '''

OBJECTS["ax_approval_grant_revocation_boundary"] = '''
    CREATE TRIGGER main.ax_approval_grant_revocation_boundary
    BEFORE INSERT ON ax_approval_grant_revocations
    WHEN NOT EXISTS (
        SELECT 1 FROM ax_approval_grants
        WHERE id=NEW.grant_id
          AND created_at<=NEW.revoked_at
    )
    BEGIN
        SELECT RAISE(ABORT,'Invalid revocation boundary');
    END
'''

class ApprovalGrantError(RuntimeError):
    pass


def normalized(sql):
    return " ".join(sql.replace("main.", "").split())


def require_context(connection):
    if not connection.in_transaction:
        raise ApprovalGrantError("Transaction required")

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise ApprovalGrantError("Foreign keys required")


def encode_time(value):
    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ApprovalGrantError("UTC timestamp required")

    return value.isoformat(timespec="microseconds")


def decode_time(value):
    if type(value) is not str:
        raise ApprovalGrantError("Invalid timestamp")

    parsed = datetime.fromisoformat(value)

    if encode_time(parsed) != value:
        raise ApprovalGrantError("Noncanonical timestamp")

    return parsed


def verify_grant_schema(connection):
    require_context(connection)

    for name, expected in OBJECTS.items():
        row = connection.execute(
            "SELECT sql FROM main.sqlite_schema WHERE name=?",
            (name,),
        ).fetchone()

        if (
            row is None
            or normalized(row[0]) != normalized(expected)
        ):
            raise ApprovalGrantError(
                "Invalid grant schema: " + name
            )

    for table in TABLES:
        if connection.execute(
            f"PRAGMA main.foreign_key_check({table})"
        ).fetchone() is not None:
            raise ApprovalGrantError(
                "Grant foreign key violation"
            )


def install_grant_schema(connection):
    require_context(connection)

    connection.execute(
        "SAVEPOINT ax_approval_grant_install"
    )

    try:
        existing = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM main.sqlite_schema"
            )
        }

        found = existing.intersection(OBJECTS)

        if found and found != set(OBJECTS):
            raise ApprovalGrantError(
                "Partial grant schema"
            )

        if not found:
            for statement in OBJECTS.values():
                connection.execute(statement)

        verify_grant_schema(connection)

        connection.execute(
            "RELEASE ax_approval_grant_install"
        )

    except BaseException:
        connection.execute(
            "ROLLBACK TO ax_approval_grant_install"
        )
        connection.execute(
            "RELEASE ax_approval_grant_install"
        )
        raise


def load_approval_grants(
    connection,
    actor_id,
    department_id,
):
    verify_grant_schema(connection)

    if not (
        valid_identity(actor_id)
        and valid_identity(department_id)
    ):
        raise ApprovalGrantError("Invalid identity")

    try:
        effective_department = get_effective_department_id(
            connection, actor_id
        )
    except DepartmentAssociationError as exc:
        raise ApprovalGrantError(
            "Effective department required"
        ) from exc

    if effective_department != department_id:
        raise ApprovalGrantError(
            "Effective department required"
        )

    rows = connection.execute(
        "SELECT g.id,g.actor_id,g.department_id,"
        "g.action,g.effect,g.granted_by,g.reason,"
        "g.created_at,g.starts_at,g.expires_at,"
        "r.revoked_at,r.revoked_by,r.reason "
        "FROM main.ax_approval_grants g "
        "LEFT JOIN main.ax_approval_grant_revocations r "
        "ON r.grant_id=g.id "
        "WHERE g.actor_id=? AND g.department_id=? "
        "ORDER BY g.id",
        (actor_id, department_id),
    ).fetchall()

    grants = []

    for row in rows:
        if not all(
            valid_identity(value)
            for value in (row[0], row[1], row[2], row[5])
        ):
            raise ApprovalGrantError(
                "Invalid grant identity"
            )

        if row[1] != actor_id or row[2] != department_id:
            raise ApprovalGrantError(
                "Grant binding mismatch"
            )

        if row[1] == row[5] or not valid_reason(row[6]):
            raise ApprovalGrantError(
                "Invalid grant metadata"
            )

        created = decode_time(row[7])
        starts = decode_time(row[8])

        expires = (
            None if row[9] is None
            else decode_time(row[9])
        )

        revoked = (
            None if row[10] is None
            else decode_time(row[10])
        )

        if starts < created:
            raise ApprovalGrantError(
                "Invalid grant lifetime"
            )

        if revoked is not None:
            if (
                revoked < created
                or not valid_identity(row[11])
                or not valid_reason(row[12])
            ):
                raise ApprovalGrantError(
                    "Invalid revocation metadata"
                )

        elif row[11] is not None or row[12] is not None:
            raise ApprovalGrantError(
                "Incomplete revocation metadata"
            )

        # A future grant revoked before its activation
        # must never become effective.
        if revoked is not None and revoked < starts:
            revoked = starts

        grant = ApprovalGrant(
            actor_id=actor_id,
            department_id=department_id,
            action=row[3],
            effect=row[4],
            starts_at=starts,
            expires_at=expires,
            revoked_at=revoked,
        )

        if not grant_is_valid(grant):
            raise ApprovalGrantError(
                "Malformed approval grant"
            )

        grants.append(grant)

    return tuple(grants)
