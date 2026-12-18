from backend.permissions.department_repository import (
    require_write_context,
    DepartmentPersistenceError,
)

TARGET_CONSTRAINT_VERSION = "1.0.0"

TABLES = (
    "individual_permissions_v2",
    "department_permissions",
)

CATEGORIES = (
    "document", "catalog", "image",
    "aircraft", "component", "topic",
)


class TargetIntegrityError(DepartmentPersistenceError):
    pass


def target_predicate(prefix, *, historical=False):
    scope = f"{prefix}.scope"
    target = f"{prefix}.target"

    categories = ",".join(
        "'" + value + "'" for value in CATEGORIES
    )

    record_table = (
        "record_identity_registry"
        if historical else "records"
    )

    record_column = (
        "record_id" if historical else "id"
    )

    return f'''
        typeof({target})='text'
        AND instr({target},char(0))=0
        AND (
            (
                {scope}='category'
                AND {target} IN ({categories})
            )
            OR (
                {scope}='record'
                AND length({target}) BETWEEN 1 AND 19
                AND {target} NOT GLOB '*[^0-9]*'
                AND substr({target},1,1)<>'0'
                AND CAST(CAST({target} AS INTEGER) AS TEXT)
                    ={target}
                AND EXISTS (
                    SELECT 1 FROM {record_table} r
                    JOIN record_identity_registry h
                      ON h.record_id=r.{record_column}
                    WHERE r.{record_column}
                        =CAST({target} AS INTEGER)
                )
            )
            OR (
                {scope}='branch'
                AND length({target}) BETWEEN 1 AND 512
                AND {target} NOT GLOB '*[^A-Z0-9-]*'
                AND substr({target},1,1)<>'-'
                AND substr({target},-1,1)<>'-'
                AND instr({target},'--')=0
                AND length({target})
                    -length(replace({target},'-',''))<=9
            )
        )
    '''


def verify_existing_targets(connection):
    require_write_context(connection)

    for table in TABLES:
        predicate = target_predicate(
            "p", historical=True
        )

        invalid = connection.execute(
            f'''
            SELECT p.id FROM {table} p
            WHERE COALESCE(({predicate}),0)<>1
            LIMIT 1
            '''
        ).fetchone()

        if invalid is not None:
            raise TargetIntegrityError(
                f"Invalid historical target: {table}"
            )

    return True


def install_target_constraints(connection):
    require_write_context(connection)

    connection.execute(
        "SAVEPOINT permission_target_install"
    )

    try:
        verify_existing_targets(connection)

        for table in TABLES:
            predicate = target_predicate("NEW")

            connection.execute(f'''
                CREATE TRIGGER {table}_target_integrity
                BEFORE INSERT ON {table}
                WHEN COALESCE(({predicate}),0)<>1
                BEGIN
                    SELECT RAISE(
                        ABORT,'Invalid permission target'
                    );
                END
            ''')

        connection.execute(
            "RELEASE permission_target_install"
        )

    except BaseException:
        connection.execute(
            "ROLLBACK TO permission_target_install"
        )
        connection.execute(
            "RELEASE permission_target_install"
        )
        raise
