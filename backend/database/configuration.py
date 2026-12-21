"""Central SQLite connection configuration."""

CONNECTION_TIMEOUT_SECONDS = 15
BUSY_TIMEOUT_MS = 15000
CACHE_SIZE_KIB = 2000
WAL_AUTOCHECKPOINT_PAGES = 1000
JOURNAL_SIZE_LIMIT_BYTES = 64 * 1024 * 1024

CONNECTION_PRAGMAS = (
    ("foreign_keys", "ON", 1),
    ("busy_timeout", BUSY_TIMEOUT_MS, BUSY_TIMEOUT_MS),
    ("synchronous", "FULL", 2),
    ("locking_mode", "NORMAL", "normal"),
    ("recursive_triggers", "ON", 1),
    ("read_uncommitted", "OFF", 0),
    ("cache_size", -CACHE_SIZE_KIB, -CACHE_SIZE_KIB),
    (
        "wal_autocheckpoint",
        WAL_AUTOCHECKPOINT_PAGES,
        WAL_AUTOCHECKPOINT_PAGES
    ),
    (
        "journal_size_limit",
        JOURNAL_SIZE_LIMIT_BYTES,
        JOURNAL_SIZE_LIMIT_BYTES
    ),
    ("mmap_size", 0, 0),
)


class SQLiteConfigurationError(RuntimeError):
    """Raised when a required SQLite setting cannot be applied."""


def configure_connection(connection):
    """Apply and verify connection-local SQLite settings."""

    if connection.in_transaction:
        raise SQLiteConfigurationError(
            "Cannot configure an active transaction"
        )

    for name, value, expected in CONNECTION_PRAGMAS:

        connection.execute(
            f"PRAGMA {name}={value}"
        )

        result = connection.execute(
            f"PRAGMA {name}"
        ).fetchone()

        # In-memory databases may not expose mmap_size.
        if name == "mmap_size" and result is None:
            continue

        if result is None or result[0] != expected:

            actual = (
                None if result is None else result[0]
            )

            raise SQLiteConfigurationError(
                f"PRAGMA {name}: "
                f"expected {expected!r}, got {actual!r}"
            )

    return connection


def inspect_connection(connection):
    """Return effective connection configuration."""

    result = {}

    names = [
        name
        for name, _, _ in CONNECTION_PRAGMAS
    ]

    names.extend([
        "journal_mode",
        "page_size",
        "secure_delete",
        "trusted_schema",
        "user_version"
    ])

    for name in names:

        row = connection.execute(
            f"PRAGMA {name}"
        ).fetchone()

        result[name] = (
            None if row is None else row[0]
        )

    return result
