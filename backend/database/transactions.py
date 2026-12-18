"""Central transaction management for AERONEX."""

from contextlib import contextmanager

from backend.database.db import db
from backend.database import runtime_safety


class TransactionError(RuntimeError):
    """Base transaction contract error."""


class ActiveTransactionError(TransactionError):
    """Raised when a connection already has a transaction."""


class TransactionStateError(TransactionError):
    """Raised when transaction ownership is violated."""


VALID_MODES = frozenset({
    "DEFERRED",
    "IMMEDIATE",
    "EXCLUSIVE"
})


@contextmanager
def transaction(connection=None, *, mode="IMMEDIATE"):
    """
    Manage one explicit database transaction.

    A supplied connection remains owned by the caller.
    An internally created connection is always closed.

    Nested transactions are not supported.
    The caller must not commit or roll back manually.
    """

    if not isinstance(mode, str):
        raise ValueError("Invalid transaction mode")

    mode = mode.strip().upper()

    if mode not in VALID_MODES:
        raise ValueError("Invalid transaction mode")

    owns_connection = connection is None

    if owns_connection:
        connection = db()

    try:

        if connection.in_transaction:

            raise ActiveTransactionError(
                "Connection already has an active transaction"
            )

        connection.execute("BEGIN " + mode)

        try:

            yield connection

            if not connection.in_transaction:

                raise TransactionStateError(
                    "Transaction ended outside its manager"
                )

            connection.commit()

        except BaseException as original_error:

            try:

                if connection.in_transaction:
                    connection.rollback()

            except BaseException as rollback_error:

                raise TransactionError(
                    "Transaction rollback failed"
                ) from rollback_error

            raise

    finally:

        if owns_connection:
            connection.close()


@contextmanager
def read_transaction(connection=None):
    """Open a protected deferred transaction for consistent reads.

    A borrowed connection remains owned by its caller.
    Its previous query-only setting is restored on exit.

    Callers must not change connection settings or manage
    transaction boundaries inside this context.
    """

    owns_connection = connection is None

    if owns_connection:
        connection = db()

    try:

        if connection.in_transaction:

            raise ActiveTransactionError(
                "Connection already has an active transaction"
            )

        previous_query_only = (
            runtime_safety.is_query_only(connection)
        )

        try:

            if not previous_query_only:

                connection.execute(
                    "PRAGMA query_only=ON"
                )

            if not runtime_safety.is_query_only(connection):

                raise TransactionStateError(
                    "Unable to enable read-only protection"
                )

            with transaction(
                connection,
                mode="DEFERRED"
            ) as active_connection:

                yield active_connection

                if not runtime_safety.is_query_only(
                    active_connection
                ):

                    raise TransactionStateError(
                        "Read-only protection changed "
                        "inside transaction"
                    )

        finally:

            if connection.in_transaction:

                raise TransactionStateError(
                    "Cannot restore read-only settings "
                    "while a transaction remains active"
                )

            if runtime_safety.is_query_only(
                connection
            ) != previous_query_only:

                connection.execute(
                    "PRAGMA query_only="
                    + (
                        "ON"
                        if previous_query_only
                        else "OFF"
                    )
                )

            if runtime_safety.is_query_only(
                connection
            ) != previous_query_only:

                raise TransactionStateError(
                    "Unable to restore query-only state"
                )

    finally:

        if owns_connection:
            connection.close()


@contextmanager
def write_transaction(connection=None):
    """Open a writable immediate transaction.

    Borrowed connections remain owned by their caller.
    Read-only connections cannot start write transactions.
    """

    owns_connection = connection is None

    if owns_connection:
        connection = db()

    try:

        if connection.in_transaction:
            raise ActiveTransactionError(
                "Connection already has an active transaction"
            )

        runtime_safety.require_writable_state(connection)

        with transaction(
            connection,
            mode="IMMEDIATE"
        ) as active_connection:

            yield active_connection

    finally:

        if owns_connection:
            connection.close()

@contextmanager
def read_snapshot(connection):
    """Reuse an active transaction or open a protected read.

    The connection is always owned by the caller.
    An existing transaction is never committed, rolled back,
    closed or reconfigured by this context manager.

    Existing write transactions remain writable.
    Callers must not change transaction boundaries.
    """

    if connection is None:
        raise ValueError("A connection is required")

    if connection.in_transaction:

        yield connection

        if not connection.in_transaction:

            raise TransactionStateError(
                "Borrowed transaction ended inside snapshot"
            )

        return

    with read_transaction(connection) as active_connection:

        yield active_connection
