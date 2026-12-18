"""Explicit SQLite WAL lifecycle management."""

from backend.database.provider import sqlite3

from backend.database import runtime_safety

from backend.database.configuration import (
    inspect_connection
)


class WALConfigurationError(RuntimeError):
    """Raised when a WAL operation cannot be completed."""


def get_journal_mode(connection):
    """Return the current SQLite journal mode."""

    result = connection.execute(
        "PRAGMA main.journal_mode"
    ).fetchone()

    if result is None:
        raise WALConfigurationError(
            "Journal mode is unavailable"
        )

    return str(result[0]).lower()


def _require_idle(connection):
    """Reject journal changes inside active transactions."""

    if connection.in_transaction:
        raise WALConfigurationError(
            "Journal mode cannot be changed "
            "inside an active transaction"
        )


def _require_file_database(connection):
    """Reject temporary and in-memory databases."""

    databases = connection.execute(
        "PRAGMA database_list"
    ).fetchall()

    for row in databases:

        if row[1] == "main":

            if not row[2]:
                raise WALConfigurationError(
                    "WAL requires a file-backed database"
                )

            return

    raise WALConfigurationError(
        "Main database is unavailable"
    )


def _set_journal_mode(connection, mode):
    """Apply an explicitly supported journal mode."""

    if mode not in ("WAL", "DELETE"):
        raise WALConfigurationError(
            "Unsupported journal mode"
        )

    _require_idle(connection)
    _require_file_database(connection)

    try:

        runtime_safety.require_writable_state(
            connection
        )

        if mode == "WAL":

            runtime_safety.require_wal_runtime()

    except runtime_safety.RuntimeSafetyError as error:

        raise WALConfigurationError(
            str(error)
        ) from error

    if get_journal_mode(connection) == mode.lower():
        return mode.lower()

    try:

        result = connection.execute(
            "PRAGMA main.journal_mode=" + mode
        ).fetchone()

    except sqlite3.DatabaseError as error:

        raise WALConfigurationError(
            "Journal mode change failed: " + mode
        ) from error

    actual = (
        None if result is None
        else str(result[0]).lower()
    )

    if actual != mode.lower():
        raise WALConfigurationError(
            f"Expected {mode.lower()}, got {actual}"
        )

    return actual


def enable_wal(connection):
    """Enable WAL on an idle, local file-backed database.

    The caller owns the connection and must ensure
    that the database is on a supported local filesystem.
    """

    return _set_journal_mode(connection, "WAL")


def disable_wal(connection):
    """Return to DELETE mode during controlled maintenance.

    The caller must coordinate other database connections.
    """

    return _set_journal_mode(connection, "DELETE")


def require_wal(connection):
    """Verify WAL without modifying the database."""

    mode = get_journal_mode(connection)

    if mode != "wal":
        raise WALConfigurationError(
            f"WAL required, current mode: {mode}"
        )

    return mode


def get_wal_status(connection):
    """Inspect WAL configuration without running a checkpoint."""

    settings = inspect_connection(connection)

    return {
        "enabled": get_journal_mode(connection) == "wal",
        "journal_mode": get_journal_mode(connection),
        "synchronous": settings["synchronous"],
        "busy_timeout": settings["busy_timeout"],
        "foreign_keys": settings["foreign_keys"],
        "recursive_triggers": settings["recursive_triggers"],
        "wal_autocheckpoint": settings["wal_autocheckpoint"],
        "journal_size_limit": settings["journal_size_limit"],
        "page_size": settings["page_size"],
        "in_transaction": connection.in_transaction,
    }
