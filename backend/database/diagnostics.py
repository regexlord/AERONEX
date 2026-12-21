"""Observational SQLite diagnostics for AERONEX."""

from backend.database.provider import sqlite3

from pathlib import Path

from backend.database.configuration import (
    inspect_connection
)

from backend.database.wal import (
    get_wal_status
)

from backend.database import runtime_safety


class DiagnosticsError(RuntimeError):
    """Database diagnostics could not be collected."""


def get_database_path(connection):
    """Return the main database path, if file-backed."""

    rows = connection.execute(
        "PRAGMA database_list"
    ).fetchall()

    for row in rows:

        if row[1] == "main":

            return (
                Path(row[2])
                if row[2]
                else None
            )

    raise DiagnosticsError(
        "Main database is unavailable"
    )


def _get_file_status(path):
    """Inspect a file without opening or modifying it."""

    try:

        stat = path.stat()

    except FileNotFoundError:

        return {
            "exists": False,
            "size_bytes": 0
        }

    except OSError as error:

        raise DiagnosticsError(
            "Unable to inspect database storage"
        ) from error

    return {
        "exists": True,
        "size_bytes": stat.st_size
    }


def get_storage_status(connection):
    """Report observed database and sidecar sizes."""

    path = get_database_path(connection)

    if path is None:

        return {
            "file_backed": False,
            "database": None,
            "wal": None,
            "shm": None,
            "journal": None,
            "total_size_bytes": None
        }

    files = {
        "database": path,
        "wal": Path(str(path) + "-wal"),
        "shm": Path(str(path) + "-shm"),
        "journal": Path(str(path) + "-journal")
    }

    result = {
        "file_backed": True
    }

    for name, file_path in files.items():

        result[name] = _get_file_status(
            file_path
        )

    result["total_size_bytes"] = sum(
        result[name]["size_bytes"]
        for name in files
    )

    return result


def get_page_status(connection):
    """Return logical database page statistics."""

    values = {}

    for name in (
        "page_size",
        "page_count",
        "freelist_count"
    ):

        row = connection.execute(
            "PRAGMA main." + name
        ).fetchone()

        if (
            row is None
            or type(row[0]) is not int
            or row[0] < 0
        ):

            raise DiagnosticsError(
                "Invalid page statistic: " + name
            )

        values[name] = row[0]

    page_size = values["page_size"]
    page_count = values["page_count"]
    free_pages = values["freelist_count"]

    if (
        page_size <= 0
        or free_pages > page_count
    ):

        raise DiagnosticsError(
            "Inconsistent page statistics"
        )

    values["used_pages"] = (
        page_count - free_pages
    )

    values["logical_size_bytes"] = (
        page_count * page_size
    )

    values["free_page_bytes"] = (
        free_pages * page_size
    )

    values["free_page_ratio"] = (
        free_pages / page_count
        if page_count
        else 0.0
    )

    return values


def get_runtime_status():
    """Report the SQLite runtime and version policy."""

    return {
        "sqlite_version":
            sqlite3.sqlite_version,
        "sqlite_version_info":
            list(sqlite3.sqlite_version_info),
        "sqlite_threadsafety":
            sqlite3.threadsafety,
        "checkpoint_runtime_approved":
            runtime_safety.is_wal_runtime_approved(),
        "runtime_safety":
            runtime_safety.get_runtime_safety_status()
    }


def get_journal_diagnostics(connection):
    """Inspect journal configuration without checkpointing."""

    result = get_wal_status(connection)

    try:

        result["query_only"] = (
            runtime_safety.is_query_only(
                connection
            )
        )

    except runtime_safety.UnsafeConnectionStateError as error:

        raise DiagnosticsError(
            str(error)
        ) from error

    result["checkpoint_runtime_approved"] = (
        runtime_safety.is_wal_runtime_approved()
    )

    result["checkpoint_preconditions_met"] = (
        result["enabled"]
        and not result["in_transaction"]
        and not result["query_only"]
        and result["checkpoint_runtime_approved"]
    )

    return result


def get_database_diagnostics(connection):
    """Collect an observational database diagnostics report."""

    return {
        "runtime": get_runtime_status(),
        "configuration":
            inspect_connection(connection),
        "journal":
            get_journal_diagnostics(connection),
        "storage":
            get_storage_status(connection),
        "pages":
            get_page_status(connection)
    }
