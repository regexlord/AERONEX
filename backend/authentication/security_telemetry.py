"""Bounded security telemetry for rejected login attempts."""

import json
import time
import math

from threading import RLock

from backend.audit.logger import log_event
from backend.database.transactions import write_transaction


TELEMETRY_VERSION = "1.0.0"
EVENT_INTERVAL_SECONDS = 60

VALID_REASONS = frozenset({
    "account_limit",
    "account_pending",
    "ip_limit",
    "concurrency_limit",
    "account_capacity",
    "ip_capacity"
})

MAX_COUNTER = (1 << 63) - 1


class SecurityTelemetry:

    def __init__(
        self,
        *,
        interval=EVENT_INTERVAL_SECONDS,
        clock=time.monotonic
    ):

        if (
            type(interval) not in (int, float)
            or not math.isfinite(interval)
            or interval < 60
        ):
            raise ValueError("Invalid telemetry interval")

        if not callable(clock):
            raise TypeError("Invalid telemetry clock")

        self._interval = interval
        self._clock = clock
        self._lock = RLock()

        self.clear()

    @staticmethod
    def _increment(value):
        return min(MAX_COUNTER, value + 1)

    def clear(self):

        with self._lock:

            if getattr(self, "_pending", set()):
                raise RuntimeError(
                    "Telemetry writes still active"
                )

            self._last = {}
            self._pending = set()

            self._observed = {
                reason: 0 for reason in VALID_REASONS
            }

            self._suppressed = {
                reason: 0 for reason in VALID_REASONS
            }

            self._written = {
                reason: 0 for reason in VALID_REASONS
            }

            self._failed = {
                reason: 0 for reason in VALID_REASONS
            }

    def record(self, reason, retry_after, connection_factory):

        if not isinstance(reason, str):
            return False

        if reason not in VALID_REASONS:
            return False

        if (
            type(retry_after) is not int
            or retry_after < 1
        ):
            return False

        if not callable(connection_factory):
            return False

        with self._lock:

            now = self._clock()

            if (
                type(now) not in (int, float)
                or not math.isfinite(now)
            ):
                return False

            self._observed[reason] = self._increment(
                self._observed[reason]
            )

            previous = self._last.get(reason)

            if (
                reason in self._pending
                or (
                    previous is not None
                    and now - previous < self._interval
                )
            ):

                self._suppressed[reason] = self._increment(
                    self._suppressed[reason]
                )

                return False

            self._last[reason] = now
            self._pending.add(reason)

            suppressed = self._suppressed[reason]
            self._suppressed[reason] = 0

        success = False

        try:

            details = json.dumps(
                {
                    "version": TELEMETRY_VERSION,
                    "reason": reason,
                    "retry_after": min(retry_after, 86400),
                    "previously_suppressed": suppressed
                },
                sort_keys=True,
                separators=(",", ":")
            )

            with connection_factory() as connection:

                connection.execute(
                    "PRAGMA busy_timeout=0"
                )

                with write_transaction(connection):

                    log_event(
                        connection,
                        module="authentication",
                        action="LOGIN_RATE_LIMITED",
                        result="denied",
                        target_type="rate_limit",
                        target_id=reason,
                        details=details
                    )

            success = True

        except Exception:

            # Telemetry must never disable login protection.
            # No exception text or request data is persisted.
            success = False

        finally:

            with self._lock:

                self._pending.discard(reason)

                if success:

                    self._written[reason] = self._increment(
                        self._written[reason]
                    )

                else:

                    self._failed[reason] = self._increment(
                        self._failed[reason]
                    )

                    self._suppressed[reason] = min(
                        MAX_COUNTER,
                        self._suppressed[reason]
                        + suppressed
                        + 1
                    )

        return success

    def snapshot(self):

        with self._lock:

            return {
                "version": TELEMETRY_VERSION,
                "interval_seconds": self._interval,
                "observed": dict(self._observed),
                "suppressed": dict(self._suppressed),
                "written": dict(self._written),
                "failed": dict(self._failed),
                "pending": len(self._pending)
            }


security_telemetry = SecurityTelemetry()
