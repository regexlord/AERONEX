from backend.database.indexes import (
    ensure_indexes,
    require_indexes,
)

from backend.permissions.department_repository import (
    require_write_context,
)

from backend.permissions.rule_loader import (
    require_read_context,
)

from backend.permissions.schema_fingerprint import (
    canonical_sql,
)

PERMISSION_INDEX_VERSION = "1.0.0"

EXPIRATION_INDEX_NAME = (
    "idx_individual_v2_expiration"
)

EXPIRATION_INDEX_SQL = (
    "CREATE INDEX idx_individual_v2_expiration "
    "ON individual_permissions_v2(expires_at)"
)


class PermissionIndexError(RuntimeError):
    pass


def expiration_index_definition(connection):
    require_read_context(connection)

    return connection.execute(
        '''
        SELECT type,tbl_name,sql
        FROM main.sqlite_master
        WHERE name=?
        ''',
        (EXPIRATION_INDEX_NAME,),
    ).fetchone()


def verify_expiration_index(connection):
    row = expiration_index_definition(connection)

    if row is None:
        raise PermissionIndexError(
            "Individual expiration index missing"
        )

    if (
        row[0] != "index"
        or row[1] != "individual_permissions_v2"
        or type(row[2]) is not str
        or canonical_sql(row[2])
        != canonical_sql(EXPIRATION_INDEX_SQL)
    ):
        raise PermissionIndexError(
            "Individual expiration index mismatch"
        )

    return True


def verify_permission_indexes(connection):
    require_read_context(connection)

    require_indexes(connection)
    verify_expiration_index(connection)

    return True


def install_permission_indexes(connection):
    require_write_context(connection)

    connection.execute(
        "SAVEPOINT permission_index_install"
    )

    try:
        created = list(
            ensure_indexes(connection)
        )

        row = expiration_index_definition(
            connection
        )

        if row is None:
            connection.execute(
                EXPIRATION_INDEX_SQL
            )

            created.append(
                EXPIRATION_INDEX_NAME
            )

        verify_permission_indexes(connection)

        connection.execute(
            "RELEASE SAVEPOINT permission_index_install"
        )

        return tuple(created)

    except BaseException:
        connection.execute(
            "ROLLBACK TO SAVEPOINT permission_index_install"
        )

        connection.execute(
            "RELEASE SAVEPOINT permission_index_install"
        )

        raise
