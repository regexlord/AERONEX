"""Process-local login abuse protection for AERONEX."""

import hashlib
import ipaddress
import math
import time

from collections import deque
from dataclasses import dataclass, field
from threading import RLock
from contextlib import contextmanager


RATE_LIMIT_POLICY_VERSION = "1.0.0"

ACCOUNT_FAILURE_LIMIT = 5
ACCOUNT_WINDOW_SECONDS = 900
ACCOUNT_LOCK_SECONDS = 900

IP_ATTEMPT_LIMIT = 60
IP_WINDOW_SECONDS = 60

MAX_CONCURRENT_ATTEMPTS = 4
MAX_ACCOUNT_KEYS = 10000
MAX_IP_KEYS = 10000


class RateLimitExceeded(RuntimeError):

    def __init__(self, retry_after, reason):

        self.retry_after = max(
            1, math.ceil(retry_after)
        )

        self.reason = reason

        super().__init__("Login temporarily restricted")


@dataclass
class AccountState:

    failures: deque = field(default_factory=deque)
    blocked_until: float = 0.0
    pending: int = 0


@dataclass
class Attempt:

    failed: bool = False
    succeeded: bool = False

    def failure(self):

        if self.succeeded:
            raise RuntimeError("Attempt already succeeded")

        self.failed = True

    def success(self):

        if self.failed:
            raise RuntimeError("Attempt already failed")

        self.succeeded = True


def normalize_client_ip(value):

    if not isinstance(value, str):
        return "unknown"

    if len(value) > 128 or "%" in value:
        return "unknown"

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "unknown"

    if isinstance(address, ipaddress.IPv6Address):

        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped

    return str(address)


def account_key(username):

    if not isinstance(username, str):
        raise ValueError("Invalid username")

    if len(username) > 256:
        raise ValueError("Username too long")

    normalized = username.strip().translate(
        str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "abcdefghijklmnopqrstuvwxyz"
        )
    )

    return hashlib.sha256(
        normalized.encode("utf-8")
    ).hexdigest()


class LoginRateLimiter:

    def __init__(
        self,
        *,
        account_limit=ACCOUNT_FAILURE_LIMIT,
        account_window=ACCOUNT_WINDOW_SECONDS,
        account_lock=ACCOUNT_LOCK_SECONDS,
        ip_limit=IP_ATTEMPT_LIMIT,
        ip_window=IP_WINDOW_SECONDS,
        max_concurrent=MAX_CONCURRENT_ATTEMPTS,
        max_accounts=MAX_ACCOUNT_KEYS,
        max_ips=MAX_IP_KEYS,
        clock=time.monotonic
    ):

        for value in (
            account_limit, ip_limit,
            max_concurrent, max_accounts, max_ips
        ):

            if type(value) is not int or value <= 0:
                raise ValueError("Invalid rate limit capacity")

        for value in (
            account_window, account_lock, ip_window
        ):

            if (
                type(value) not in (int, float)
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError("Invalid rate limit duration")

        if not callable(clock):
            raise TypeError("Invalid rate limit clock")

        self._account_limit = account_limit
        self._account_window = account_window
        self._account_lock = account_lock
        self._ip_limit = ip_limit
        self._ip_window = ip_window
        self._max_concurrent = max_concurrent
        self._max_accounts = max_accounts
        self._max_ips = max_ips
        self._clock = clock

        self._lock = RLock()
        self._accounts = {}
        self._ips = {}
        self._active = 0
        self._last_time = None

    def _now(self):

        now = self._clock()

        if (
            type(now) not in (int, float)
            or not math.isfinite(now)
        ):
            raise RuntimeError("Invalid rate limit clock")

        if (
            self._last_time is not None
            and now < self._last_time
        ):
            raise RuntimeError("Rate limit clock moved backwards")

        self._last_time = now

        return now

    @staticmethod
    def _trim(queue, now, window):

        while queue and now - queue[0] >= window:
            queue.popleft()

    def _purge_locked(self, now):

        for key, state in list(self._accounts.items()):

            self._trim(
                state.failures,
                now,
                self._account_window
            )

            if state.blocked_until <= now:
                state.blocked_until = 0.0

            if (
                not state.failures
                and not state.blocked_until
                and not state.pending
            ):
                del self._accounts[key]

        for key, queue in list(self._ips.items()):

            self._trim(queue, now, self._ip_window)

            if not queue:
                del self._ips[key]

    def _admit(self, key, ip):

        with self._lock:

            now = self._now()

            self._purge_locked(now)

            queue = self._ips.get(ip)

            if queue is None:

                if len(self._ips) >= self._max_ips:
                    raise RateLimitExceeded(
                        self._ip_window, "ip_capacity"
                    )

                queue = deque()
                self._ips[ip] = queue

            if len(queue) >= self._ip_limit:

                raise RateLimitExceeded(
                    self._ip_window - (now - queue[0]),
                    "ip_limit"
                )

            queue.append(now)

            state = self._accounts.get(key)

            if state is not None:

                if state.blocked_until > now:

                    raise RateLimitExceeded(
                        state.blocked_until - now,
                        "account_limit"
                    )

                if (
                    len(state.failures) + state.pending
                    >= self._account_limit
                ):

                    raise RateLimitExceeded(
                        1, "account_pending"
                    )

            if self._active >= self._max_concurrent:

                raise RateLimitExceeded(
                    1, "concurrency_limit"
                )

            if state is None:

                if len(self._accounts) >= self._max_accounts:

                    raise RateLimitExceeded(
                        self._account_window,
                        "account_capacity"
                    )

                state = AccountState()
                self._accounts[key] = state

            state.pending += 1
            self._active += 1

    def _finish(self, key, attempt):

        with self._lock:

            state = self._accounts[key]

            state.pending -= 1
            self._active -= 1

            now = self._now()

            self._trim(
                state.failures,
                now,
                self._account_window
            )

            if attempt.succeeded:

                state.failures.clear()
                state.blocked_until = 0.0

            elif attempt.failed:

                state.failures.append(now)

                if len(state.failures) >= self._account_limit:

                    state.blocked_until = (
                        now + self._account_lock
                    )

                    state.failures.clear()

            if (
                not state.pending
                and not state.failures
                and state.blocked_until <= now
            ):

                self._accounts.pop(key, None)

    @contextmanager
    def attempt(self, username, client_ip):

        key = account_key(username)
        ip = normalize_client_ip(client_ip)

        outcome = Attempt()

        self._admit(key, ip)

        try:
            yield outcome
        finally:
            self._finish(key, outcome)

    def purge_expired(self):

        with self._lock:
            self._purge_locked(self._now())

    def clear(self):

        with self._lock:

            if self._active:
                raise RuntimeError("Login attempts still active")

            self._accounts.clear()
            self._ips.clear()
            self._last_time = None

    def snapshot(self):

        with self._lock:

            self._purge_locked(self._now())

            return {
                "account_keys": len(self._accounts),
                "ip_keys": len(self._ips),
                "active_attempts": self._active,
                "blocked_accounts": sum(
                    bool(state.blocked_until)
                    for state in self._accounts.values()
                )
            }


login_rate_limiter = LoginRateLimiter()
