'''Candidate database metadata constraints.

Uses built-in SQLite expressions only.
Caller owns transaction and migration ordering.
Install after renewal and department schemas.
'''

from backend.permissions.department_repository import (
    require_write_context,
    DepartmentPersistenceError,
)

METADATA_CONSTRAINT_VERSION = "1.0.0"

DIGIT = "[0-9]"

TIMESTAMP_PATTERN = (
    DIGIT * 4 + "-" + DIGIT * 2 + "-"
    + DIGIT * 2 + "T" + DIGIT * 2 + ":"
    + DIGIT * 2 + ":" + DIGIT * 2 + "."
    + DIGIT * 6 + "+00:00"
)

# Python str.strip whitespace characters.
WHITESPACE = tuple(
    n for n in range(0x110000)
    if chr(n).isspace()
)

WHITESPACE_SQL = (
    "char(" + ",".join(map(str, WHITESPACE)) + ")"
)


def valid_timestamp_sql(column):
    year = f"CAST(substr({column},1,4) AS INTEGER)"
    month = f"CAST(substr({column},6,2) AS INTEGER)"
    day = f"CAST(substr({column},9,2) AS INTEGER)"

    leap = (
        f"({year}%400=0 OR "
        f"({year}%4=0 AND {year}%100<>0))"
    )

    max_day = f'''
        CASE
            WHEN {month}=2 THEN
                CASE WHEN {leap} THEN 29 ELSE 28 END
            WHEN {month} IN (4,6,9,11) THEN 30
            ELSE 31
        END
    '''

    return f'''(
        typeof({column})='text'
        AND length({column})=32
        AND instr({column},char(0))=0
        AND {column} GLOB '{TIMESTAMP_PATTERN}'
        AND {year} BETWEEN 1 AND 9999
        AND {month} BETWEEN 1 AND 12
        AND {day} BETWEEN 1 AND ({max_day})
        AND CAST(substr({column},12,2) AS INTEGER)
            BETWEEN 0 AND 23
        AND CAST(substr({column},15,2) AS INTEGER)
            BETWEEN 0 AND 59
        AND CAST(substr({column},18,2) AS INTEGER)
            BETWEEN 0 AND 59
    )'''


def valid_text_sql(column, *, required):
    minimum = 1 if required else 0

    # Reject embedded NUL and ASCII/C1 controls.
    # Tab and newline remain valid inside text.
    controls = [
        n for n in range(1,160)
        if (n<32 or n>=127) and n not in (9,10)
    ]

    control_checks = " AND ".join(
        f"instr({column},char({n}))=0"
        for n in controls
    )

    return f'''(
        typeof({column})='text'
        AND instr({column},char(0))=0
        AND length({column}) BETWEEN {minimum} AND 2000
        AND {column}=trim({column},{WHITESPACE_SQL})
        AND {control_checks}
    )'''


def department_predicate(prefix):
    created = prefix + "created_at"
    updated = prefix + "updated_at"

    return f'''(
        {valid_timestamp_sql(created)}
        AND {valid_timestamp_sql(updated)}
        AND {updated}>={created}
        AND {valid_text_sql(prefix+"description", required=False)}
    )'''


def permission_predicate(prefix):
    created = prefix + "created_at"
    expires = prefix + "expires_at"

    return f'''(
        {valid_timestamp_sql(created)}
        AND (
            {expires} IS NULL OR (
                {valid_timestamp_sql(expires)}
                AND {expires}>{created}
            )
        )
        AND {valid_text_sql(prefix+"reason", required=True)}
        AND {valid_text_sql(prefix+"description", required=False)}
    )'''


def revocation_predicate(prefix):
    return f'''(
        {valid_timestamp_sql(prefix+"revoked_at")}
        AND {valid_text_sql(prefix+"reason", required=True)}
    )'''


TABLE_DEFINITIONS = (
    ("departments", department_predicate),
    ("individual_permissions_v2", permission_predicate),
    ("department_permissions", permission_predicate),
    ("individual_permission_revocations", revocation_predicate),
    ("department_permission_revocations", revocation_predicate),
)

REVOCATION_PARENTS = (
    (
        "individual_permission_revocations",
        "individual_permissions_v2",
    ),
    (
        "department_permission_revocations",
        "department_permissions",
    ),
)


def verify_existing_metadata(connection):
    require_write_context(connection)

    for table, predicate in TABLE_DEFINITIONS:
        invalid = connection.execute(
            f"SELECT 1 FROM {table} "
            f"WHERE COALESCE(({predicate('')}),0)<>1 "
            "LIMIT 1"
        ).fetchone()

        if invalid is not None:
            raise DepartmentPersistenceError(
                "Invalid existing metadata: " + table
            )

    for table, parent in REVOCATION_PARENTS:
        invalid = connection.execute(f'''
            SELECT 1
            FROM {table} r
            LEFT JOIN {parent} p ON p.id=r.permission_id
            WHERE p.id IS NULL
               OR r.revoked_at<p.created_at
            LIMIT 1
        ''').fetchone()

        if invalid is not None:
            raise DepartmentPersistenceError(
                "Invalid revocation history: " + table
            )


def install_metadata_constraints(connection):
    require_write_context(connection)

    # Validate existing rows before creating any triggers.
    verify_existing_metadata(connection)

    for table, predicate in TABLE_DEFINITIONS:
        for operation in ("INSERT", "UPDATE"):
            connection.execute(f'''
                CREATE TRIGGER
                    {table}_metadata_guard_{operation.lower()}
                BEFORE {operation} ON {table}
                WHEN COALESCE(
                    ({predicate("NEW.")}),0
                )<>1
                BEGIN
                    SELECT RAISE(
                        ABORT,'Invalid canonical metadata'
                    );
                END
            ''')
