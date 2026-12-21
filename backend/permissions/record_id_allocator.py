"""Transaction-bound record identity allocation."""

from backend.permissions.department_repository import (
    require_write_context,
)

from backend.permissions.record_identity import (
    verify_record_identity_registry,
    record_identity_state,
)


RECORD_ID_ALLOCATOR_VERSION = "1.0.0"

MAX_RECORD_ID = 9223372036854775807

REQUIRED_TRIGGERS = frozenset({
    "record_identity_registry_no_update",
    "record_identity_registry_no_delete",
    "record_identity_registry_no_replace",
    "records_identity_insert_guard",
    "records_identity_register",
    "records_identity_update_guard",
})


class RecordAllocationError(RuntimeError):
    pass


class RecordIDExhausted(RecordAllocationError):
    pass


def require_allocator_context(connection):

    require_write_context(connection)

    databases = {
        row[1]
        for row in connection.execute(
            "PRAGMA database_list"
        )
    }

    if databases - {"main", "temp"}:
        raise RecordAllocationError(
            "Attached databases not supported"
        )

    if connection.execute(
        "SELECT 1 FROM sqlite_temp_master LIMIT 1"
    ).fetchone() is not None:
        raise RecordAllocationError(
            "Temporary schema objects not supported"
        )

    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM main.sqlite_master "
            "WHERE type='table'"
        )
    }

    if not {
        "records",
        "record_identity_registry",
    }.issubset(tables):
        raise RecordAllocationError(
            "Record identity schema required"
        )

    triggers = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM main.sqlite_master "
            "WHERE type='trigger'"
        )
    }

    if not REQUIRED_TRIGGERS.issubset(triggers):
        raise RecordAllocationError(
            "Record identity protection missing"
        )


def next_record_id(connection):
    """Return a candidate ID, not a reserved identity."""

    require_allocator_context(connection)

    verify_record_identity_registry(connection)

    highest = connection.execute(
        "SELECT MAX(record_id) "
        "FROM main.record_identity_registry"
    ).fetchone()[0]

    if highest is None:
        return 1

    if (
        type(highest) is not int
        or highest <= 0
        or highest > MAX_RECORD_ID
    ):
        raise RecordAllocationError(
            "Invalid record identity high-water mark"
        )

    if highest == MAX_RECORD_ID:
        raise RecordIDExhausted(
            "Record identity space exhausted"
        )

    return highest + 1


def create_record_with_identity(
    connection,
    *,
    code,
    title,
    kind,
    platform="",
    part="",
    restricted=0,
    filename=None,
    stored=None,
):
    """Insert and register a record in the caller transaction."""

    require_allocator_context(connection)

    connection.execute(
        "SAVEPOINT aeronex_record_allocation"
    )

    try:

        # Obtain SQLite write intent before reading
        # the historical high-water mark.
        connection.execute(
            "UPDATE main.records SET id=id WHERE 0"
        )

        record_id = next_record_id(connection)

        result = connection.execute(
            "INSERT INTO main.records "
            "(id,code,title,kind,platform,part,"
            "restricted,filename,stored) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (
                record_id,
                code,
                title,
                kind,
                platform,
                part,
                restricted,
                filename,
                stored,
            ),
        )

        if result.lastrowid != record_id:
            raise RecordAllocationError(
                "Allocated record identity mismatch"
            )

        if record_identity_state(
            connection, record_id
        ) != "ACTIVE":
            raise RecordAllocationError(
                "New record identity was not registered"
            )

        connection.execute(
            "RELEASE aeronex_record_allocation"
        )

        return record_id

    except BaseException:

        connection.execute(
            "ROLLBACK TO aeronex_record_allocation"
        )

        connection.execute(
            "RELEASE aeronex_record_allocation"
        )

        raise
