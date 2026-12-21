"""Explicit SQLite checkpoint management."""

from backend.database.provider import sqlite3

from backend.database import runtime_safety

from dataclasses import dataclass
from typing import Optional

from backend.database.wal import (
    get_journal_mode
)


VALID_CHECKPOINT_MODES = frozenset({
    "PASSIVE",
    "FULL",
    "RESTART",
    "TRUNCATE"
})


class CheckpointError(RuntimeError):
    """Base checkpoint operation error."""


class CheckpointModeError(CheckpointError):
    """Unsupported checkpoint mode."""


class CheckpointStateError(CheckpointError):
    """Unsafe database or transaction state."""


class CheckpointRuntimeError(CheckpointError):
    """SQLite runtime has not passed the safety gate."""


@dataclass(frozen=True)
class CheckpointResult:
    """Structured result returned by SQLite."""

    mode: str
    busy: bool
    log_frames: Optional[int]
    checkpointed_frames: Optional[int]

    @property
    def remaining_frames(self) -> Optional[int]:

        if (
            self.log_frames is None
            or self.checkpointed_frames is None
        ):
            return None

        return (
            self.log_frames
            - self.checkpointed_frames
        )

    @property
    def complete(self):

        return (
            not self.busy
            and self.remaining_frames == 0
        )

    @property
    def partial(self):

        remaining = self.remaining_frames

        return (
            remaining is not None
            and remaining > 0
        )

    @property
    def status(self):

        if self.busy:
            return "BUSY"

        if self.partial:
            return "PARTIAL"

        return "COMPLETE"

    def as_dict(self):

        return {
            "mode": self.mode,
            "busy": self.busy,
            "log_frames": self.log_frames,
            "checkpointed_frames":
                self.checkpointed_frames,
            "remaining_frames":
                self.remaining_frames,
            "complete": self.complete,
            "partial": self.partial,
            "status": self.status
        }


def normalize_checkpoint_mode(mode):

    if not isinstance(mode, str):

        raise CheckpointModeError(
            "Invalid checkpoint mode"
        )

    mode = mode.strip().upper()

    if mode not in VALID_CHECKPOINT_MODES:

        raise CheckpointModeError(
            "Unsupported checkpoint mode"
        )

    return mode


def is_checkpoint_runtime_approved():

    return (
        runtime_safety.is_wal_runtime_approved()
    )


def require_checkpoint_runtime():

    try:

        runtime_safety.require_wal_runtime()

    except runtime_safety.UnsafeSQLiteRuntimeError as error:

        raise CheckpointRuntimeError(
            str(error)
        ) from error


def parse_checkpoint_result(mode, row):

    mode = normalize_checkpoint_mode(mode)

    if row is None or len(row) != 3:

        raise CheckpointError(
            "Invalid checkpoint result"
        )

    busy, log_frames, checkpointed = row

    if any(
        type(value) is not int
        for value in row
    ):

        raise CheckpointError(
            "Invalid checkpoint result types"
        )

    if busy not in (0, 1):

        raise CheckpointError(
            "Invalid checkpoint busy status"
        )

    # SQLITE_BUSY can leave both frame counts unavailable.
    # Preserve BUSY without inventing numerical frame values.
    if busy == 1 and log_frames == -1 and checkpointed == -1:

        return CheckpointResult(
            mode=mode,
            busy=True,
            log_frames=None,
            checkpointed_frames=None
        )

    if log_frames < 0 or checkpointed < 0:

        raise CheckpointError(
            "WAL frame counts are unavailable"
        )

    if checkpointed > log_frames:

        raise CheckpointError(
            "Invalid checkpoint frame counts"
        )

    return CheckpointResult(
        mode=mode,
        busy=bool(busy),
        log_frames=log_frames,
        checkpointed_frames=checkpointed
    )


def run_checkpoint(
    connection,
    mode="PASSIVE"
):
    """
    Run an explicit checkpoint on the main database.

    The connection remains owned by the caller.
    This function does not commit, roll back,
    close the connection or change journal mode.
    """

    mode = normalize_checkpoint_mode(mode)

    try:

        runtime_safety.require_writable_state(
            connection
        )

    except runtime_safety.UnsafeConnectionStateError as error:

        raise CheckpointStateError(
            str(error)
        ) from error

    if get_journal_mode(connection) != "wal":

        raise CheckpointStateError(
            "Checkpoint requires WAL mode"
        )

    require_checkpoint_runtime()

    try:

        row = connection.execute(
            "PRAGMA main.wal_checkpoint("
            + mode
            + ")"
        ).fetchone()

    except sqlite3.DatabaseError as error:

        raise CheckpointError(
            "Checkpoint execution failed"
        ) from error

    return parse_checkpoint_result(
        mode,
        row
    )
