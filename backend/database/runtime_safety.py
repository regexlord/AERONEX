"""Central SQLite runtime safety policy for AERONEX."""

from backend.database.provider import sqlite3


MINIMUM_WAL_SQLITE_VERSION = (3, 51, 3)

RUNTIME_SAFETY_POLICY_VERSION = "1.0.0"


class RuntimeSafetyError(RuntimeError):
    """Base SQLite safety policy error."""


class UnsafeSQLiteRuntimeError(RuntimeSafetyError):
    """SQLite runtime does not satisfy the WAL version policy."""


class UnsafeConnectionStateError(RuntimeSafetyError):
    """Connection state does not permit maintenance."""


def get_sqlite_runtime_version():
    """Return the linked SQLite runtime version."""

    version = sqlite3.sqlite_version_info

    if (
        not isinstance(version, tuple)
        or len(version) != 3
        or any(
            type(value) is not int
            or value < 0
            for value in version
        )
    ):

        raise UnsafeSQLiteRuntimeError(
            "Invalid SQLite runtime version"
        )

    return version


def is_wal_runtime_approved():
    """Check the conservative minimum version policy."""

    try:

        version = get_sqlite_runtime_version()

    except UnsafeSQLiteRuntimeError:

        return False

    return version >= MINIMUM_WAL_SQLITE_VERSION


def require_wal_runtime():
    """Reject WAL operations on unapproved runtimes."""

    if not is_wal_runtime_approved():

        minimum = ".".join(
            str(value)
            for value in MINIMUM_WAL_SQLITE_VERSION
        )

        raise UnsafeSQLiteRuntimeError(
            "SQLite runtime is not approved "
            "for WAL operations: "
            + str(sqlite3.sqlite_version)
            + "; minimum required: "
            + minimum
        )


def get_runtime_safety_status():
    """Report the version policy without database access."""

    approved = is_wal_runtime_approved()

    return {
        "policy_version":
            RUNTIME_SAFETY_POLICY_VERSION,
        "sqlite_version":
            sqlite3.sqlite_version,
        "minimum_wal_sqlite_version":
            ".".join(
                str(value)
                for value in MINIMUM_WAL_SQLITE_VERSION
            ),
        "wal_runtime_approved":
            approved,
        "status":
            "VERSION_POLICY_MET"
            if approved
            else "BLOCKED"
    }


def is_query_only(connection):
    """Inspect the connection query-only setting."""

    try:

        row = connection.execute(
            "PRAGMA query_only"
        ).fetchone()

    except sqlite3.DatabaseError as error:

        raise UnsafeConnectionStateError(
            "Unable to inspect query-only state"
        ) from error

    if (
        row is None
        or len(row) != 1
        or type(row[0]) is not int
        or row[0] not in (0, 1)
    ):

        raise UnsafeConnectionStateError(
            "Query-only state is unavailable"
        )

    return bool(row[0])


def require_writable_state(connection):
    """Require an idle connection without query-only mode.

    This does not establish filesystem write permission
    or exclusive ownership of the database.
    """

    if connection.in_transaction:

        raise UnsafeConnectionStateError(
            "Maintenance requires an idle connection"
        )

    if is_query_only(connection):

        raise UnsafeConnectionStateError(
            "Maintenance is prohibited in query-only mode"
        )
