import threading

from concurrent.futures import ThreadPoolExecutor

import pytest

from backend.authentication.rate_limiter import (
    LoginRateLimiter,
    RateLimitExceeded,
    Attempt,
    account_key,
    normalize_client_ip
)


pytestmark = pytest.mark.security


class Clock:

    def __init__(self):
        self.value = 1000.0

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


def fail(limiter, username="admin", ip="127.0.0.1"):

    with limiter.attempt(username, ip) as attempt:
        attempt.failure()


def reject(limiter, username, ip, reason):

    with pytest.raises(RateLimitExceeded) as captured:

        with limiter.attempt(username, ip):
            pytest.fail("Unexpected admission")

    assert captured.value.reason == reason
    assert captured.value.retry_after >= 1

    return captured.value.retry_after


@pytest.mark.parametrize("limit", [1, 2, 3, 5, 10])
def test_account_failure_threshold(limit):

    limiter = LoginRateLimiter(
        account_limit=limit,
        clock=Clock()
    )

    for _ in range(limit):
        fail(limiter)

    assert reject(
        limiter, "admin", "127.0.0.2",
        "account_limit"
    ) == 900


@pytest.mark.parametrize(
    "elapsed, expected",
    [(0, 900), (1, 899), (450, 450),
     (899, 1), (899.9, 1)]
)
def test_account_retry_after(elapsed, expected):

    clock = Clock()

    limiter = LoginRateLimiter(
        account_limit=1,
        clock=clock
    )

    fail(limiter)

    clock.advance(elapsed)

    assert reject(
        limiter, "admin", "127.0.0.2",
        "account_limit"
    ) == expected


@pytest.mark.parametrize("elapsed", [900, 901, 1800])
def test_account_lock_expiration(elapsed):

    clock = Clock()

    limiter = LoginRateLimiter(
        account_limit=1,
        clock=clock
    )

    fail(limiter)

    clock.advance(elapsed)

    with limiter.attempt(
        "admin", "127.0.0.2"
    ) as attempt:
        attempt.success()

    assert limiter.snapshot()["blocked_accounts"] == 0


def test_account_failure_window_expiration():

    clock = Clock()

    limiter = LoginRateLimiter(
        account_limit=2,
        clock=clock
    )

    fail(limiter)
    clock.advance(900)
    fail(limiter)

    assert limiter.snapshot()["blocked_accounts"] == 0


def test_success_clears_failure_counter():

    limiter = LoginRateLimiter(
        account_limit=2,
        clock=Clock()
    )

    fail(limiter)

    with limiter.attempt(
        "admin", "127.0.0.1"
    ) as attempt:
        attempt.success()

    fail(limiter)

    assert limiter.snapshot()["blocked_accounts"] == 0


def test_independent_account_isolation():

    limiter = LoginRateLimiter(
        account_limit=1,
        clock=Clock()
    )

    fail(limiter)

    with limiter.attempt(
        "viewer", "127.0.0.1"
    ) as attempt:
        attempt.success()

    reject(
        limiter, "admin", "127.0.0.2",
        "account_limit"
    )


@pytest.mark.parametrize(
    "username",
    ["ADMIN", "Admin", " admin ", " AdMiN "]
)
def test_account_alias_protection(username):

    limiter = LoginRateLimiter(
        account_limit=1,
        clock=Clock()
    )

    fail(limiter)

    reject(
        limiter, username, "127.0.0.2",
        "account_limit"
    )


@pytest.mark.parametrize("limit", [1, 3, 10, 60])
def test_ip_attempt_threshold(limit):

    limiter = LoginRateLimiter(
        ip_limit=limit,
        clock=Clock()
    )

    for index in range(limit):

        with limiter.attempt(
            f"user{index}", "127.0.0.1"
        ):
            pass

    reject(
        limiter, "other", "127.0.0.1",
        "ip_limit"
    )


@pytest.mark.parametrize("elapsed", [60, 61, 120])
def test_ip_window_expiration(elapsed):

    clock = Clock()

    limiter = LoginRateLimiter(
        ip_limit=1,
        clock=clock
    )

    with limiter.attempt(
        "user1", "127.0.0.1"
    ):
        pass

    clock.advance(elapsed)

    with limiter.attempt(
        "user2", "127.0.0.1"
    ):
        pass


def test_ip_isolation():

    limiter = LoginRateLimiter(
        ip_limit=1,
        clock=Clock()
    )

    with limiter.attempt(
        "user1", "127.0.0.1"
    ):
        pass

    with limiter.attempt(
        "user2", "127.0.0.2"
    ):
        pass


@pytest.mark.parametrize(
    "value, expected",
    [
        ("127.0.0.1", "127.0.0.1"),
        ("::1", "::1"),
        ("::ffff:127.0.0.1", "127.0.0.1"),
        ("2001:0db8::1", "2001:db8::1"),
        ("invalid", "unknown"),
        ("", "unknown"),
        (None, "unknown"),
        (123, "unknown"),
        ("fe80::1%eth0", "unknown"),
        ("x" * 129, "unknown")
    ]
)
def test_ip_normalization(value, expected):

    assert normalize_client_ip(value) == expected


@pytest.mark.parametrize(
    "value",
    [None, 123, [], {}, "x" * 257]
)
def test_invalid_account_key(value):

    with pytest.raises(ValueError):
        account_key(value)


def test_hashed_account_identifier():

    key = account_key("admin")

    assert len(key) == 64
    assert key != "admin"
    assert key == account_key(" ADMIN ")


@pytest.mark.parametrize(
    "parameter",
    [
        "account_limit",
        "ip_limit",
        "max_concurrent",
        "max_accounts",
        "max_ips"
    ]
)
@pytest.mark.parametrize("value", [0, -1, True, 1.5])
def test_invalid_capacity_configuration(
    parameter, value
):

    with pytest.raises(ValueError):

        LoginRateLimiter(
            **{parameter: value}
        )


@pytest.mark.parametrize(
    "parameter",
    ["account_window", "account_lock", "ip_window"]
)
@pytest.mark.parametrize(
    "value",
    [0, -1, True, float("inf"), float("nan")]
)
def test_invalid_duration_configuration(
    parameter, value
):

    with pytest.raises(ValueError):

        LoginRateLimiter(
            **{parameter: value}
        )


def test_account_capacity():

    limiter = LoginRateLimiter(
        max_accounts=1,
        clock=Clock()
    )

    fail(limiter, "user1")

    reject(
        limiter, "user2", "127.0.0.2",
        "account_capacity"
    )

    assert limiter.snapshot()["account_keys"] == 1


def test_ip_capacity():

    limiter = LoginRateLimiter(
        max_ips=1,
        clock=Clock()
    )

    with limiter.attempt(
        "user1", "127.0.0.1"
    ):
        pass

    reject(
        limiter, "user2", "127.0.0.2",
        "ip_capacity"
    )


def test_expired_state_cleanup():

    clock = Clock()

    limiter = LoginRateLimiter(clock=clock)

    fail(limiter)

    clock.advance(900)
    limiter.purge_expired()

    assert limiter.snapshot() == {
        "account_keys": 0,
        "ip_keys": 0,
        "active_attempts": 0,
        "blocked_accounts": 0
    }


def test_internal_exception_releases_capacity():

    limiter = LoginRateLimiter(
        max_concurrent=1,
        clock=Clock()
    )

    with pytest.raises(RuntimeError):

        with limiter.attempt(
            "user1", "127.0.0.1"
        ):
            raise RuntimeError("Synthetic failure")

    assert limiter.snapshot()["active_attempts"] == 0

    with limiter.attempt(
        "user2", "127.0.0.2"
    ):
        pass


def test_clear_rejects_active_attempts():

    limiter = LoginRateLimiter(clock=Clock())

    with limiter.attempt(
        "admin", "127.0.0.1"
    ):

        with pytest.raises(RuntimeError):
            limiter.clear()

    limiter.clear()

    assert limiter.snapshot()["active_attempts"] == 0


@pytest.mark.parametrize(
    "first, second",
    [("success", "failure"), ("failure", "success")]
)
def test_conflicting_attempt_outcomes(first, second):

    attempt = Attempt()

    getattr(attempt, first)()

    with pytest.raises(RuntimeError):
        getattr(attempt, second)()


@pytest.mark.parametrize("capacity", [1, 2, 4, 8])
def test_real_thread_concurrency_capacity(capacity):

    limiter = LoginRateLimiter(
        max_concurrent=capacity,
        clock=Clock()
    )

    admitted = threading.Barrier(capacity + 1)
    release = threading.Event()

    def worker(index):

        with limiter.attempt(
            f"user{index}", "127.0.0.1"
        ) as attempt:

            admitted.wait(timeout=10)

            if not release.wait(timeout=10):
                raise RuntimeError("Release timeout")

            attempt.success()

        return True

    with ThreadPoolExecutor(
        max_workers=capacity
    ) as executor:

        futures = [
            executor.submit(worker, index)
            for index in range(capacity)
        ]

        try:

            admitted.wait(timeout=10)

            assert (
                limiter.snapshot()["active_attempts"]
                == capacity
            )

            reject(
                limiter, "extra", "127.0.0.2",
                "concurrency_limit"
            )

        finally:

            release.set()

        assert all(
            future.result(timeout=10)
            for future in futures
        )

    assert limiter.snapshot()["active_attempts"] == 0


@pytest.mark.parametrize("capacity", [1, 2, 4])
def test_same_account_pending_reservations(capacity):

    limiter = LoginRateLimiter(
        account_limit=capacity,
        max_concurrent=capacity + 2,
        clock=Clock()
    )

    admitted = threading.Barrier(capacity + 1)
    release = threading.Event()

    def worker(index):

        with limiter.attempt(
            "admin", f"127.0.0.{index + 1}"
        ) as attempt:

            admitted.wait(timeout=10)

            if not release.wait(timeout=10):
                raise RuntimeError("Release timeout")

            attempt.failure()

    with ThreadPoolExecutor(
        max_workers=capacity
    ) as executor:

        futures = [
            executor.submit(worker, index)
            for index in range(capacity)
        ]

        try:

            admitted.wait(timeout=10)

            reject(
                limiter, "admin", "127.0.0.100",
                "account_pending"
            )

        finally:

            release.set()

        for future in futures:
            future.result(timeout=10)

    assert limiter.snapshot()["active_attempts"] == 0

    reject(
        limiter, "admin", "127.0.0.101",
        "account_limit"
    )


@pytest.mark.parametrize("workers", [8, 16, 32])
def test_concurrent_ip_counter_integrity(workers):

    limiter = LoginRateLimiter(
        ip_limit=5,
        max_concurrent=workers,
        clock=Clock()
    )

    barrier = threading.Barrier(workers)

    def worker(index):

        barrier.wait(timeout=10)

        try:

            with limiter.attempt(
                f"user{index}", "127.0.0.1"
            ) as attempt:
                attempt.success()

            return "admitted"

        except RateLimitExceeded as error:

            return error.reason

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        results = list(
            executor.map(worker, range(workers))
        )

    assert results.count("admitted") == 5
    assert results.count("ip_limit") == workers - 5

    assert limiter.snapshot()["active_attempts"] == 0
