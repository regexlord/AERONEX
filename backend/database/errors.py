"""SQLite error classification across Python runtimes."""

from backend.database.provider import sqlite3

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class DatabaseErrorKind(str, Enum):

    BUSY = "BUSY"
    LOCKED = "LOCKED"
    READONLY = "READONLY"
    CONSTRAINT = "CONSTRAINT"
    INTERRUPTED = "INTERRUPTED"
    OTHER = "OTHER"


PRIMARY_ERROR_CODES = {
    5: DatabaseErrorKind.BUSY,
    6: DatabaseErrorKind.LOCKED,
    8: DatabaseErrorKind.READONLY,
    9: DatabaseErrorKind.INTERRUPTED,
    19: DatabaseErrorKind.CONSTRAINT
}


@dataclass(frozen=True)
class DatabaseErrorInfo:

    kind: DatabaseErrorKind
    sqlite_code: Optional[int]
    primary_code: Optional[int]
    sqlite_name: Optional[str]
    classification_source: str

    @property
    def is_contention(self):

        return self.kind in (
            DatabaseErrorKind.BUSY,
            DatabaseErrorKind.LOCKED
        )

    def as_dict(self):

        return {
            "kind": self.kind.value,
            "sqlite_code": self.sqlite_code,
            "primary_code": self.primary_code,
            "sqlite_name": self.sqlite_name,
            "classification_source":
                self.classification_source,
            "is_contention": self.is_contention
        }


def classify_database_error(error):

    if not isinstance(error, sqlite3.Error):
        raise TypeError("Expected a SQLite error")

    code = getattr(error, "sqlite_errorcode", None)
    name = getattr(error, "sqlite_errorname", None)

    if not isinstance(name, str):
        name = None

    if type(code) is int and code > 0:

        primary = code & 0xff

        return DatabaseErrorInfo(
            PRIMARY_ERROR_CODES.get(
                primary,
                DatabaseErrorKind.OTHER
            ),
            code,
            primary,
            name,
            "sqlite_code"
        )

    message = str(error).strip().lower()

    kind = DatabaseErrorKind.OTHER
    source = "unclassified"

    if isinstance(error, sqlite3.IntegrityError):

        kind = DatabaseErrorKind.CONSTRAINT
        source = "exception_type"

    elif isinstance(error, sqlite3.OperationalError):

        if message in (
            "database is locked",
            "database is busy"
        ):

            kind = DatabaseErrorKind.BUSY

        elif (
            message == "database table is locked"
            or message.startswith(
                "database table is locked:"
            )
            or message == "database schema is locked"
            or message.startswith(
                "database schema is locked:"
            )
        ):

            kind = DatabaseErrorKind.LOCKED

        elif message in (
            "attempt to write a readonly database",
            "attempt to write a read-only database"
        ):

            kind = DatabaseErrorKind.READONLY

        elif message == "interrupted":

            kind = DatabaseErrorKind.INTERRUPTED

        if kind != DatabaseErrorKind.OTHER:
            source = "legacy_message"

    return DatabaseErrorInfo(
        kind,
        None,
        None,
        name,
        source
    )
