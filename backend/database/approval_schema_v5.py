
from __future__ import annotations

from backend.database.operations_schema_v5 import (
    verify_operations_schema,
)

SCHEMA_VERSION = "1.0.0"


class ApprovalSchemaError(RuntimeError):
    pass


TABLES = {
    "ax_approval_requests": '''
        CREATE TABLE main.ax_approval_requests (
            id TEXT PRIMARY KEY NOT NULL
                CHECK(length(trim(id)) BETWEEN 1 AND 128),
            leave_request_id TEXT NOT NULL UNIQUE
                REFERENCES ax_leave_requests(id)
                ON DELETE RESTRICT,
            requester_id TEXT NOT NULL
                REFERENCES users(user_id)
                ON DELETE RESTRICT,
            personnel_id TEXT NOT NULL
                REFERENCES ax_personnel(id)
                ON DELETE RESTRICT,
            subject_user_id TEXT
                REFERENCES users(user_id)
                ON DELETE RESTRICT,
            department_id TEXT NOT NULL
                REFERENCES departments(department_id)
                ON DELETE RESTRICT,
            created_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP
        ) STRICT
    ''',

    "ax_approval_decisions": '''
        CREATE TABLE main.ax_approval_decisions (
            id TEXT PRIMARY KEY NOT NULL
                CHECK(length(trim(id)) BETWEEN 1 AND 128),
            approval_request_id TEXT NOT NULL UNIQUE
                REFERENCES ax_approval_requests(id)
                ON DELETE RESTRICT,
            actor_id TEXT NOT NULL
                REFERENCES users(user_id)
                ON DELETE RESTRICT,
            decision TEXT NOT NULL
                CHECK(decision IN (
                    'APPROVED',
                    'REJECTED',
                    'CANCELLED'
                )),
            reason TEXT NOT NULL
                CHECK(length(trim(
                    reason,
                    char(9)||char(10)||char(13)||' '
                )) BETWEEN 1 AND 1000
                AND instr(reason,char(0))=0),
            created_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP
        ) STRICT
    ''',
}


INDEXES = {
    "ax_approval_department_lookup": '''
        CREATE INDEX main.ax_approval_department_lookup
        ON ax_approval_requests(
            department_id,created_at
        )
    ''',

    "ax_approval_requester_lookup": '''
        CREATE INDEX main.ax_approval_requester_lookup
        ON ax_approval_requests(
            requester_id,created_at
        )
    ''',

    "ax_approval_actor_lookup": '''
        CREATE INDEX main.ax_approval_actor_lookup
        ON ax_approval_decisions(
            actor_id,created_at
        )
    ''',
}


TRIGGERS = {}


for table, unique_column in (
    ("ax_approval_requests", "leave_request_id"),
    ("ax_approval_decisions", "approval_request_id"),
):
    for action in ("UPDATE", "DELETE"):
        name = table + "_no_" + action.lower()

        TRIGGERS[name] = f'''
            CREATE TRIGGER main.{name}
            BEFORE {action} ON {table}
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Immutable approval history'
                );
            END
        '''

    name = table + "_no_replace"

    TRIGGERS[name] = f'''
        CREATE TRIGGER main.{name}
        BEFORE INSERT ON {table}
        WHEN EXISTS (
            SELECT 1 FROM {table}
            WHERE id=NEW.id
               OR rowid=NEW.rowid
               OR {unique_column}=NEW.{unique_column}
        )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Approval history replacement denied'
            );
        END
    '''


TRIGGERS["ax_approval_request_binding_guard"] = '''
    CREATE TRIGGER main.ax_approval_request_binding_guard
    BEFORE INSERT ON ax_approval_requests
    WHEN NOT EXISTS (
        SELECT 1
        FROM ax_leave_requests AS lr
        JOIN ax_personnel AS p
            ON p.id=lr.personnel_id
        JOIN departments AS d
            ON d.department_id=p.department_id
        JOIN users AS requester
            ON requester.user_id=lr.created_by
        WHERE lr.id=NEW.leave_request_id
          AND lr.created_by=NEW.requester_id
          AND lr.personnel_id=NEW.personnel_id
          AND p.department_id=NEW.department_id
          AND p.user_id IS NEW.subject_user_id
          AND p.active=1
          AND d.is_active=1
          AND requester.digest!='!disabled'
          AND (
              p.user_id IS NULL
              OR EXISTS (
                  SELECT 1 FROM users AS subject
                  WHERE subject.user_id=p.user_id
                    AND subject.digest!='!disabled'
              )
          )
    )
    OR EXISTS (
        SELECT 1 FROM ax_leave_ledger
        WHERE request_id=NEW.leave_request_id
    )
    BEGIN
        SELECT RAISE(
            ABORT,
            'Invalid approval request binding'
        );
    END
'''


TRIGGERS["ax_approval_decision_identity_guard"] = '''
    CREATE TRIGGER main.ax_approval_decision_identity_guard
    BEFORE INSERT ON ax_approval_decisions
    WHEN NOT EXISTS (
        SELECT 1
        FROM ax_approval_requests AS r
        JOIN users AS actor
            ON actor.user_id=NEW.actor_id
        JOIN ax_personnel AS p
            ON p.id=r.personnel_id
        JOIN departments AS d
            ON d.department_id=r.department_id
        WHERE r.id=NEW.approval_request_id
          AND actor.digest!='!disabled'
          AND p.active=1
          AND d.is_active=1
          AND p.department_id=r.department_id
          AND p.user_id IS r.subject_user_id
          AND (
              (
                  NEW.decision='CANCELLED'
                  AND NEW.actor_id=r.requester_id
              )
              OR (
                  NEW.decision IN (
                      'APPROVED','REJECTED'
                  )
                  AND NEW.actor_id!=r.requester_id
                  AND (
                      r.subject_user_id IS NULL
                      OR NEW.actor_id!=r.subject_user_id
                  )
              )
          )
    )
    BEGIN
        SELECT RAISE(
            ABORT,
            'Invalid approval decision identity'
        );
    END
'''


VIEWS = {
    "ax_approval_status": '''
        CREATE VIEW main.ax_approval_status AS
        SELECT
            r.id AS approval_request_id,
            r.leave_request_id,
            r.requester_id,
            r.personnel_id,
            r.subject_user_id,
            r.department_id,
            r.created_at AS requested_at,
            COALESCE(
                d.decision,'PENDING'
            ) AS status,
            d.id AS decision_id,
            d.actor_id AS decision_actor_id,
            d.reason AS decision_reason,
            d.created_at AS decided_at
        FROM ax_approval_requests AS r
        LEFT JOIN ax_approval_decisions AS d
            ON d.approval_request_id=r.id
    ''',
}


OBJECTS = {
    **TABLES,
    **INDEXES,
    **TRIGGERS,
    **VIEWS,
}


def normalized(sql):
    return " ".join(
        sql.replace("main.", "").split()
    )


def require_context(connection):
    if not connection.in_transaction:
        raise ApprovalSchemaError(
            "Active transaction required"
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise ApprovalSchemaError(
            "Foreign keys required"
        )

    if connection.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] != 5:
        raise ApprovalSchemaError(
            "V5 required"
        )

    verify_operations_schema(connection)


def verify_approval_schema(connection):
    require_context(connection)

    for name, expected in OBJECTS.items():
        row = connection.execute(
            '''
            SELECT sql
            FROM main.sqlite_schema
            WHERE name=?
            ''',
            (name,),
        ).fetchone()

        if (
            row is None
            or row[0] is None
            or normalized(row[0]) != normalized(expected)
        ):
            raise ApprovalSchemaError(
                "Approval schema mismatch: " + name
            )

    for table in TABLES:
        if connection.execute(
            "PRAGMA main.foreign_key_check(" + table + ")"
        ).fetchone() is not None:
            raise ApprovalSchemaError(
                "Approval foreign key violation: " + table
            )


def install_approval_schema(connection):
    require_context(connection)

    connection.execute(
        "SAVEPOINT ax_approval_install"
    )

    try:
        existing = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM main.sqlite_schema"
            )
        }

        present = existing.intersection(OBJECTS)

        if present and present != set(OBJECTS):
            raise ApprovalSchemaError(
                "Partial approval schema detected"
            )

        if not present:
            for statement in OBJECTS.values():
                connection.execute(statement)

        verify_approval_schema(connection)

        if connection.execute(
            "PRAGMA main.foreign_key_check"
        ).fetchone() is not None:
            raise ApprovalSchemaError(
                "Foreign key violation"
            )

        connection.execute(
            "RELEASE ax_approval_install"
        )

    except BaseException:
        connection.execute(
            "ROLLBACK TO ax_approval_install"
        )

        connection.execute(
            "RELEASE ax_approval_install"
        )

        raise
