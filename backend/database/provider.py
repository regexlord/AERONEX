"""Mandatory central SQLite provider for AERONEX."""

from importlib.metadata import version

import pysqlite3 as sqlite3


PROVIDER_NAME = "pysqlite3"
PROVIDER_VERSION = "0.6.2"
MINIMUM_SQLITE_VERSION = (3, 51, 3)

if version(PROVIDER_NAME) != PROVIDER_VERSION:
    raise RuntimeError("Unexpected SQLite provider version")

if sqlite3.sqlite_version_info < MINIMUM_SQLITE_VERSION:
    raise RuntimeError("SQLite runtime below required version")


def get_provider_information():
    return {
        "provider": PROVIDER_NAME,
        "provider_version": version(PROVIDER_NAME),
        "sqlite_version": sqlite3.sqlite_version,
        "sqlite_version_info": sqlite3.sqlite_version_info,
        "threadsafety": sqlite3.threadsafety,
    }
