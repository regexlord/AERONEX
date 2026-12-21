"""Central SQL dump compatibility helper.

Uses the Python SQL dump implementation without opening
a connection through the standard-library SQLite engine.
"""

from sqlite3.dump import _iterdump


def iter_sql_dump(connection):
    """Yield SQL dump statements for an existing connection.

    The caller owns the connection and transaction.
    This helper does not commit, roll back or close it.
    """
    yield from _iterdump(connection)
