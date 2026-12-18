from backend.database.provider import sqlite3

from backend.config import DATA
from backend.database.configuration import (
    CONNECTION_TIMEOUT_SECONDS,
    configure_connection,
)


class ManagedConnection(sqlite3.Connection):
    """SQLite connection with deterministic context cleanup."""

    def __enter__(self):

        if getattr(self, "_context_active", False):
            raise RuntimeError(
                "Nested connection contexts are not supported"
            )

        connection = super().__enter__()

        self._context_active = True

        return connection

    def __exit__(self, exc_type, exc_value, traceback):

        try:
            return super().__exit__(
                exc_type,
                exc_value,
                traceback
            )

        finally:
            self._context_active = False
            self.close()


def db(database=None):
    """Open a configured SQLite connection."""

    target = (
        DATA / "data.db"
        if database is None
        else database
    )

    connection = sqlite3.connect(
        target,
        timeout=CONNECTION_TIMEOUT_SECONDS,
        factory=ManagedConnection
    )

    try:

        connection.enable_load_extension(False)

        connection.row_factory = sqlite3.Row

        configure_connection(connection)

        return connection

    except BaseException:

        connection.close()

        raise
