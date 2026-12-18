import hashlib

from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from threading import Barrier

import pytest

from backend.authentication.sessions import (
    SessionManager,
    SessionCapacityError,
    SessionError
)


pytestmark = [
    pytest.mark.unit,
    pytest.mark.security
]

USER_A = "11111111-1111-4111-8111-111111111111"
USER_B = "22222222-2222-4222-8222-222222222222"


class Clock:

    def __init__(self):
        self.value = 0.0

    def __call__(self):
        return self.value


@pytest.fixture
def environment():

    clock = Clock()

    manager = SessionManager(clock=clock)

    return manager, clock


def test_token_format(environment):

    manager, clock = environment

    token = manager.create(USER_A)

    assert len(token) == 43
    assert manager.resolve(token).user_id == USER_A


def test_token_uniqueness(environment):

    manager, clock = environment

    tokens = [
        manager.create(USER_A)
        for _ in range(10)
    ]

    assert len(set(tokens)) == 10


def test_raw_token_not_stored(environment):

    manager, clock = environment

    token = manager.create(USER_A)

    snapshot = manager.snapshot()

    assert token not in snapshot

    key = hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()

    assert key in snapshot
    assert snapshot[key].user_id == USER_A


def test_snapshot_is_independent(environment):

    manager, clock = environment

    token = manager.create(USER_A)

    snapshot = manager.snapshot()

    snapshot.clear()

    assert manager.resolve(token)
    assert len(manager) == 1


def test_session_record_is_immutable(environment):

    manager, clock = environment

    token = manager.create(USER_A)

    record = manager.resolve(token)

    with pytest.raises(FrozenInstanceError):

        record.user_id = USER_B


@pytest.mark.parametrize("moment,expected", [
    (0, True),
    (1, True),
    (1799, True),
    (1799.99, True),
    (1800, False),
    (1801, False),
    (3600, False)
])
def test_idle_timeout_boundary(
    environment, moment, expected
):

    manager, clock = environment

    token = manager.create(USER_A)

    clock.value = moment

    assert bool(manager.resolve(token)) is expected


def test_activity_extends_idle_timeout(environment):

    manager, clock = environment

    token = manager.create(USER_A)

    clock.value = 1700

    assert manager.resolve(token)

    clock.value = 3399

    assert manager.resolve(token, touch=False)

    clock.value = 3500

    assert manager.resolve(token) is None


def test_non_touching_lookup_does_not_extend_session(
    environment
):

    manager, clock = environment

    token = manager.create(USER_A)

    clock.value = 1799

    assert manager.resolve(token, touch=False)

    clock.value = 1800

    assert manager.resolve(token) is None


def test_absolute_timeout(environment):

    manager, clock = environment

    token = manager.create(USER_A)

    for moment in range(1000, 28800, 1000):

        clock.value = moment

        assert manager.resolve(token)

    clock.value = 28799

    assert manager.resolve(token)

    clock.value = 28800

    assert manager.resolve(token) is None


def test_clock_rollback_invalidates_session(environment):

    manager, clock = environment

    clock.value = 100

    token = manager.create(USER_A)

    clock.value = 99

    assert manager.resolve(token) is None


def test_single_session_revocation(environment):

    manager, clock = environment

    first = manager.create(USER_A)
    second = manager.create(USER_A)

    assert manager.revoke(first)

    assert manager.resolve(first) is None
    assert manager.resolve(second)


def test_user_session_revocation(environment):

    manager, clock = environment

    first = manager.create(USER_A)
    second = manager.create(USER_A)
    other = manager.create(USER_B)

    assert manager.revoke_user(USER_A) == 2

    assert manager.resolve(first) is None
    assert manager.resolve(second) is None

    assert manager.resolve(other)


def test_repeated_revocation(environment):

    manager, clock = environment

    token = manager.create(USER_A)

    assert manager.revoke(token)

    assert manager.revoke(token) is None
    assert manager.revoke_user(USER_A) == 0


def test_clear_removes_all_sessions(environment):

    manager, clock = environment

    first = manager.create(USER_A)
    second = manager.create(USER_B)

    manager.clear()

    assert len(manager) == 0
    assert manager.resolve(first) is None
    assert manager.resolve(second) is None


def test_per_user_capacity(environment):

    manager, clock = environment

    tokens = [
        manager.create(USER_A)
        for _ in range(10)
    ]

    with pytest.raises(SessionCapacityError):

        manager.create(USER_A)

    assert len(manager) == 10

    for token in tokens:

        assert manager.resolve(token)


def test_global_capacity():

    manager = SessionManager(
        max_sessions=2,
        max_per_user=1
    )

    first = manager.create(USER_A)
    second = manager.create(USER_B)

    with pytest.raises(SessionCapacityError):

        manager.create("third-user")

    assert manager.resolve(first)
    assert manager.resolve(second)


def test_expired_sessions_release_capacity():

    clock = Clock()

    manager = SessionManager(
        max_sessions=1,
        max_per_user=1,
        clock=clock
    )

    manager.create(USER_A)

    clock.value = 1800

    token = manager.create(USER_B)

    assert manager.resolve(token)
    assert len(manager) == 1


def test_expired_session_cleanup(environment):

    manager, clock = environment

    manager.create(USER_A)
    manager.create(USER_B)

    clock.value = 1800

    assert manager.purge_expired() == 2
    assert len(manager) == 0


@pytest.mark.parametrize("token", [
    None,
    123,
    True,
    [],
    {},
    "",
    "invalid",
    "x" * 42,
    "x" * 44,
    "x" * 10000,
    "!" * 43
])
def test_invalid_token_rejected(environment, token):

    manager, clock = environment

    assert manager.resolve(token) is None
    assert manager.revoke(token) is None


@pytest.mark.parametrize("identity", [
    None,
    123,
    True,
    [],
    {},
    "",
    " leading-space",
    "trailing-space ",
    "x" * 129
])
def test_invalid_identity_rejected(environment, identity):

    manager, clock = environment

    with pytest.raises(ValueError):

        manager.create(identity)


@pytest.mark.parametrize("options", [
    {"idle_timeout": 0},
    {"idle_timeout": -1},
    {"idle_timeout": True},
    {"idle_timeout": float("nan")},
    {"idle_timeout": float("inf")},
    {"absolute_timeout": 0},
    {"idle_timeout": 100, "absolute_timeout": 99},
    {"max_sessions": 0},
    {"max_per_user": 0},
    {"max_sessions": 1, "max_per_user": 2},
    {"max_sessions": True}
])
def test_invalid_configuration_rejected(options):

    with pytest.raises(ValueError):

        SessionManager(**options)


def test_invalid_clock_rejected():

    with pytest.raises(TypeError):

        SessionManager(clock=None)


@pytest.mark.parametrize("value", [
    None, True, "invalid", float("nan"), float("inf")
])
def test_invalid_clock_value(value):

    manager = SessionManager(clock=lambda: value)

    with pytest.raises(SessionError):

        manager.create(USER_A)


def test_token_collision_preserves_existing_session(
    environment, monkeypatch
):

    from backend.authentication import sessions

    manager, clock = environment

    token = "a" * 43

    monkeypatch.setattr(
        sessions.secrets,
        "token_urlsafe",
        lambda size: token
    )

    assert manager.create(USER_A) == token

    with pytest.raises(SessionError):

        manager.create(USER_B)

    assert manager.resolve(token).user_id == USER_A
    assert len(manager) == 1


@pytest.mark.parametrize("workers", [8, 16, 32])
def test_concurrent_unique_session_creation(workers):

    manager = SessionManager(
        max_sessions=100,
        max_per_user=100
    )

    barrier = Barrier(workers, timeout=15)

    def create(index):

        barrier.wait()

        return manager.create(USER_A)

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        tokens = list(
            executor.map(create, range(workers))
        )

    assert len(tokens) == workers
    assert len(set(tokens)) == workers
    assert len(manager) == workers

    for token in tokens:

        assert manager.resolve(token)


@pytest.mark.parametrize("workers", [16, 32])
def test_concurrent_per_user_capacity(workers):

    manager = SessionManager(
        max_sessions=100,
        max_per_user=10
    )

    barrier = Barrier(workers, timeout=15)

    def create(index):

        barrier.wait()

        try:
            return manager.create(USER_A)
        except SessionCapacityError:
            return None

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        results = list(
            executor.map(create, range(workers))
        )

    tokens = [
        token for token in results
        if token is not None
    ]

    assert len(tokens) == 10
    assert len(set(tokens)) == 10
    assert len(manager) == 10


def test_concurrent_global_capacity():

    workers = 32

    manager = SessionManager(
        max_sessions=10,
        max_per_user=1
    )

    barrier = Barrier(workers, timeout=15)

    def create(index):

        barrier.wait()

        try:
            return manager.create(f"user-{index}")
        except SessionCapacityError:
            return None

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        results = list(
            executor.map(create, range(workers))
        )

    assert sum(
        token is not None for token in results
    ) == 10

    assert len(manager) == 10


def test_concurrent_single_token_revocation():

    manager = SessionManager()

    token = manager.create(USER_A)

    workers = 16

    barrier = Barrier(workers, timeout=15)

    def revoke(index):

        barrier.wait()

        return manager.revoke(token)

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        results = list(
            executor.map(revoke, range(workers))
        )

    assert sum(
        result is not None for result in results
    ) == 1

    assert manager.resolve(token) is None


def test_concurrent_user_revocation():

    manager = SessionManager()

    for _ in range(10):

        manager.create(USER_A)

    other = manager.create(USER_B)

    workers = 16

    barrier = Barrier(workers, timeout=15)

    def revoke(index):

        barrier.wait()

        return manager.revoke_user(USER_A)

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        results = list(
            executor.map(revoke, range(workers))
        )

    assert sum(results) == 10

    assert len(manager) == 1
    assert manager.resolve(other)
