'''Candidate immutable record attribute protection.

Preserves branch identity semantics.
Caller owns the migration transaction.
Not installed on the production database.
'''

import re

from backend.permissions.department_repository import (
    require_write_context,
)
from backend.permissions.record_identity import (
    verify_record_identity_registry,
)
from backend.permissions.branch_identity import (
    BranchIdentityError,
)


BRANCH_ATTRIBUTE_VERSION = "1.0.0"

VALID_KINDS = frozenset({
    "topic",
    "document",
    "catalog",
    "image",
    "aircraft",
    "component",
})

CODE_PATTERN = re.compile(
    r"[A-Z0-9]+(?:-[A-Z0-9]+){0,9}"
)


def verify_existing_record_attributes(connection):
    require_write_context(connection)
    verify_record_identity_registry(connection)

    rows = connection.execute(
        "SELECT id,code,kind FROM records ORDER BY id"
    ).fetchall()

    topics = set()

    for record_id, code, kind in rows:
        if (
            type(code) is not str
            or CODE_PATTERN.fullmatch(code) is None
            or type(kind) is not str
            or kind not in VALID_KINDS
        ):
            raise BranchIdentityError(
                "Invalid existing record attributes"
            )

        if kind == "topic":
            if code in topics:
                raise BranchIdentityError(
                    "Duplicate existing branch"
                )

            topics.add(code)

    for record_id, code, kind in rows:
        parts = code.split("-")

        required = [
            "-".join(parts[:i])
            for i in range(1, len(parts))
        ]

        if kind != "topic":
            required.append(code)

        if any(parent not in topics for parent in required):
            raise BranchIdentityError(
                "Existing record hierarchy is incomplete"
            )

    return True


def install_branch_attribute_protection(connection):
    require_write_context(connection)

    verify_existing_record_attributes(connection)

    statements = (
        '''
        CREATE TRIGGER records_attributes_immutable
        BEFORE UPDATE ON records
        WHEN NEW.code IS NOT OLD.code
          OR NEW.kind IS NOT OLD.kind
        BEGIN
            SELECT RAISE(
                ABORT,
                'Record code and kind are immutable'
            );
        END
        ''',
        '''
        CREATE TRIGGER records_attributes_insert_guard
        BEFORE INSERT ON records
        BEGIN
            SELECT CASE WHEN
                typeof(NEW.code)<>'text'
                OR length(NEW.code)=0
                OR instr(NEW.code,char(0))>0
                OR NEW.code GLOB '*[^A-Z0-9-]*'
                OR substr(NEW.code,1,1)='-'
                OR substr(NEW.code,-1,1)='-'
                OR instr(NEW.code,'--')>0
                OR (
                    length(NEW.code)
                    -length(replace(NEW.code,'-',''))
                )>9
                OR typeof(NEW.kind)<>'text'
                OR NEW.kind NOT IN (
                    'topic','document','catalog',
                    'image','aircraft','component'
                )
            THEN RAISE(
                ABORT,'Invalid record attributes'
            )
            END;

            SELECT CASE WHEN
                NEW.kind='topic'
                AND EXISTS (
                    SELECT 1 FROM records
                    WHERE kind='topic'
                      AND UPPER(code)=NEW.code
                )
            THEN RAISE(
                ABORT,'Duplicate branch identity'
            )
            END;

            SELECT CASE WHEN
                NEW.kind<>'topic'
                AND NOT EXISTS (
                    SELECT 1 FROM records
                    WHERE kind='topic'
                      AND code=NEW.code
                )
            THEN RAISE(
                ABORT,'Missing record branch'
            )
            END;

            SELECT CASE WHEN EXISTS (
                WITH RECURSIVE ancestors(rest,prefix) AS (
                    SELECT NEW.code,''
                    UNION ALL
                    SELECT
                        substr(rest,instr(rest,'-')+1),
                        CASE WHEN prefix=''
                            THEN substr(
                                rest,1,instr(rest,'-')-1
                            )
                            ELSE prefix || '-' || substr(
                                rest,1,instr(rest,'-')-1
                            )
                        END
                    FROM ancestors
                    WHERE instr(rest,'-')>0
                )
                SELECT 1 FROM ancestors a
                WHERE a.prefix<>''
                  AND NOT EXISTS (
                    SELECT 1 FROM records r
                    WHERE r.kind='topic'
                      AND r.code=a.prefix
                )
            )
            THEN RAISE(
                ABORT,'Missing ancestor branch'
            )
            END;
        END
        ''',
        '''
        CREATE TRIGGER records_branch_delete_guard
        BEFORE DELETE ON records
        WHEN OLD.kind='topic'
          AND EXISTS (
              SELECT 1 FROM records r
              WHERE r.id<>OLD.id
                AND (
                    UPPER(r.code)=UPPER(OLD.code)
                    OR substr(
                        UPPER(r.code),
                        1,length(OLD.code)+1
                    )=UPPER(OLD.code)||'-'
                )
          )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Branch contains dependent records'
            );
        END
        ''',
    )

    connection.execute(
        "SAVEPOINT branch_attribute_install"
    )

    try:
        for statement in statements:
            connection.execute(statement)

        connection.execute(
            "RELEASE SAVEPOINT branch_attribute_install"
        )

    except BaseException:
        connection.execute(
            "ROLLBACK TO SAVEPOINT branch_attribute_install"
        )
        connection.execute(
            "RELEASE SAVEPOINT branch_attribute_install"
        )
        raise
