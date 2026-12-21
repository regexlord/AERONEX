"""Thread-safe, process-local session management."""

import hashlib
import math
import re
import secrets
import time

from dataclasses import dataclass, replace
from threading import RLock
from contextlib import contextmanager


SESSION_POLICY_VERSION = "2.0.0"

TOKEN_BYTES = 32

IDLE_TIMEOUT_SECONDS = 1800
ABSOLUTE_TIMEOUT_SECONDS = 28800

MAX_SESSIONS = 10000
MAX_SESSIONS_PER_USER = 10

_TOKEN_PATTERN = re.compile(
    r"[A-Za-z0-9_-]{43}",
    re.ASCII
)


class SessionError(RuntimeError):
    pass


class SessionCapacityError(SessionError):
    pass


@dataclass(frozen=True, slots=True)
class SessionRecord:

    user_id: str
    created_at: float
    last_activity: float


class SessionManager:

    def __init__(
        self,
        *,
        idle_timeout=IDLE_TIMEOUT_SECONDS,
        absolute_timeout=ABSOLUTE_TIMEOUT_SECONDS,
        max_sessions=MAX_SESSIONS,
        max_per_user=MAX_SESSIONS_PER_USER,
        clock=time.monotonic
    ):

        for value in (idle_timeout, absolute_timeout):

            if (
                type(value) not in (int, float)
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError("Invalid session timeout")

        if idle_timeout > absolute_timeout:
            raise ValueError("Idle timeout exceeds absolute timeout")

        for value in (max_sessions, max_per_user):

            if type(value) is not int or value <= 0:
                raise ValueError("Invalid session capacity")

        if max_per_user > max_sessions:
            raise ValueError("Invalid per-user capacity")

        if not callable(clock):
            raise TypeError("Invalid session clock")

        self._idle_timeout = idle_timeout
        self._absolute_timeout = absolute_timeout
        self._max_sessions = max_sessions
        self._max_per_user = max_per_user

        self._clock = clock
        self._lock = RLock()
        self._records = {}


    @contextmanager
    def coordination(self):
        """Hold the session lock across commit and revocation.

        Acquire the database write transaction first.
        Never acquire a database write transaction while
        holding this lock.
        """

        with self._lock:
            yield

    def _now(self):

        value = self._clock()

        if (
            type(value) not in (int, float)
            or not math.isfinite(value)
        ):
            raise SessionError("Invalid clock value")

        return value

    @staticmethod
    def _token_key(token):

        if not isinstance(token, str):
            return None

        if not _TOKEN_PATTERN.fullmatch(token):
            return None

        return hashlib.sha256(
            token.encode("ascii")
        ).hexdigest()

    def _expired(self, record, now):

        return (
            now < record.last_activity
            or now - record.last_activity >= self._idle_timeout
            or now - record.created_at >= self._absolute_timeout
        )

    def _purge_locked(self, now):

        expired = [
            key
            for key, record in self._records.items()
            if self._expired(record, now)
        ]

        for key in expired:
            del self._records[key]

        return len(expired)

    def create(self, user_id):

        if (
            not isinstance(user_id, str)
            or not user_id
            or len(user_id) > 128
            or user_id != user_id.strip()
        ):
            raise ValueError("Invalid user identity")

        with self._lock:

            now = self._now()

            self._purge_locked(now)

            if len(self._records) >= self._max_sessions:
                raise SessionCapacityError(
                    "Session capacity reached"
                )

            count = sum(
                record.user_id == user_id
                for record in self._records.values()
            )

            if count >= self._max_per_user:
                raise SessionCapacityError(
                    "User session capacity reached"
                )

            for _ in range(8):

                token = secrets.token_urlsafe(TOKEN_BYTES)

                key = self._token_key(token)

                if key is None:
                    raise SessionError("Invalid generated token")

                if key not in self._records:

                    self._records[key] = SessionRecord(
                        user_id=user_id,
                        created_at=now,
                        last_activity=now
                    )

                    return token

            raise SessionError("Token generation collision")

    def resolve(self, token, *, touch=True):

        key = self._token_key(token)

        if key is None:
            return None

        with self._lock:

            record = self._records.get(key)

            if record is None:
                return None

            now = self._now()

            if self._expired(record, now):

                del self._records[key]

                return None

            if touch:

                record = replace(
                    record,
                    last_activity=now
                )

                self._records[key] = record

            return record

    def revoke(self, token):

        key = self._token_key(token)

        if key is None:
            return None

        with self._lock:

            return self._records.pop(key, None)

    def revoke_user(self, user_id):

        with self._lock:

            keys = [
                key
                for key, record in self._records.items()
                if record.user_id == user_id
            ]

            for key in keys:
                del self._records[key]

            return len(keys)

    def purge_expired(self):

        with self._lock:

            return self._purge_locked(self._now())

    def clear(self):

        with self._lock:

            self._records.clear()

    def __len__(self):

        with self._lock:

            self._purge_locked(self._now())

            return len(self._records)

    def snapshot(self):

        with self._lock:

            self._purge_locked(self._now())

            return dict(self._records)


session_manager = SessionManager()
