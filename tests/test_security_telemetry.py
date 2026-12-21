import json

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest.mock import patch

import pytest

from backend.authentication.security_telemetry import (
    SecurityTelemetry,
    VALID_REASONS,
    MAX_COUNTER,
    security_telemetry
)

from backend.authentication import auth as auth_module
from backend.database.db import db


pytestmark = pytest.mark.security


class Clock:

    def __init__(self):
        self.value = 1000.0

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


@pytest.fixture
def environment(api_client):

    clock = Clock()

    engine = SecurityTelemetry(clock=clock)

    database = api_client["database"]

    def factory():
        return db(database)

    return engine, clock, factory


def events(factory):

    with factory() as connection:

        return [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM audit_logs "
                "WHERE action=? ORDER BY rowid",
                ("LOGIN_RATE_LIMITED",)
            )
        ]


@pytest.mark.parametrize("reason", sorted(VALID_REASONS))
def test_supported_reasons(environment, reason):

    engine, clock, factory = environment

    assert engine.record(reason, 60, factory)

    rows = events(factory)

    assert len(rows) == 1

    row = rows[0]

    assert row["module"] == "authentication"
    assert row["result"] == "denied"
    assert row["target_type"] == "rate_limit"
    assert row["target_id"] == reason

    details = json.loads(row["details"])

    assert details["reason"] == reason
    assert details["retry_after"] == 60
    assert details["previously_suppressed"] == 0


@pytest.mark.parametrize(
    "reason",
    [None, 1, [], {}, "", "unknown", "password"]
)
def test_invalid_reason(environment, reason):

    engine, clock, factory = environment

    assert not engine.record(reason, 60, factory)
    assert not events(factory)


@pytest.mark.parametrize(
    "retry",
    [None, True, False, 0, -1, 1.5, "60", [], {}]
)
def test_invalid_retry(environment, retry):

    engine, clock, factory = environment

    assert not engine.record(
        "account_limit", retry, factory
    )

    assert not events(factory)


@pytest.mark.parametrize(
    "interval",
    [0, -1, 59, True, None, float("nan"), float("inf")]
)
def test_invalid_interval(interval):

    with pytest.raises(ValueError):
        SecurityTelemetry(interval=interval)


def test_invalid_clock():

    with pytest.raises(TypeError):
        SecurityTelemetry(clock=None)


def test_invalid_factory(environment):

    engine, clock, factory = environment

    assert not engine.record(
        "account_limit", 60, None
    )

    assert not events(factory)


def test_retry_value_is_bounded(environment):

    engine, clock, factory = environment

    assert engine.record(
        "account_limit", 10**30, factory
    )

    details = json.loads(
        events(factory)[0]["details"]
    )

    assert details["retry_after"] == 86400


def test_rate_limit_boundary(environment):

    engine, clock, factory = environment

    assert engine.record("ip_limit", 60, factory)

    clock.advance(59.999)

    assert not engine.record(
        "ip_limit", 60, factory
    )

    clock.value = 1060.0

    assert engine.record("ip_limit", 60, factory)

    rows = events(factory)

    assert len(rows) == 2

    details = json.loads(rows[1]["details"])

    assert details["previously_suppressed"] == 1


def test_repeated_rejections_are_bounded(environment):

    engine, clock, factory = environment

    assert engine.record(
        "account_limit", 900, factory
    )

    for _ in range(1000):

        assert not engine.record(
            "account_limit", 900, factory
        )

    assert len(events(factory)) == 1

    state = engine.snapshot()

    assert state["observed"]["account_limit"] == 1001
    assert state["suppressed"]["account_limit"] == 1000
    assert state["written"]["account_limit"] == 1


def test_all_reasons_are_independent(environment):

    engine, clock, factory = environment

    for reason in VALID_REASONS:

        assert engine.record(reason, 60, factory)

        for _ in range(10):
            assert not engine.record(
                reason, 60, factory
            )

    assert len(events(factory)) == 6


def test_concurrent_rejections(environment):

    engine, clock, factory = environment

    def record(_):

        return engine.record(
            "concurrency_limit", 1, factory
        )

    with ThreadPoolExecutor(max_workers=16) as pool:

        results = list(pool.map(record, range(128)))

    assert sum(results) == 1

    assert len(events(factory)) == 1

    state = engine.snapshot()

    assert state["observed"]["concurrency_limit"] == 128
    assert state["suppressed"]["concurrency_limit"] == 127
    assert state["pending"] == 0


def test_database_failure_does_not_escape(environment):

    engine, clock, factory = environment

    def broken_factory():
        raise RuntimeError("PRIVATE_EXCEPTION_TEXT")

    assert not engine.record(
        "ip_limit", 60, broken_factory
    )

    state = engine.snapshot()

    assert state["failed"]["ip_limit"] == 1
    assert state["pending"] == 0
    assert not events(factory)

    clock.advance(60)

    assert engine.record("ip_limit", 60, factory)

    row = events(factory)[0]

    assert "PRIVATE_EXCEPTION_TEXT" not in row["details"]

    assert json.loads(
        row["details"]
    )["previously_suppressed"] == 1


def test_audit_failure_rolls_back(environment):

    engine, clock, factory = environment

    from backend.authentication import (
        security_telemetry as module
    )

    original = module.log_event

    def failing_logger(connection, **kwargs):

        original(connection, **kwargs)

        raise RuntimeError("Forced audit failure")

    with patch.object(
        module, "log_event", failing_logger
    ):

        assert not engine.record(
            "account_limit", 900, factory
        )

    assert not events(factory)

    state = engine.snapshot()

    assert state["failed"]["account_limit"] == 1
    assert state["pending"] == 0


def test_database_write_contention(environment):

    engine, clock, factory = environment

    with factory() as blocker:

        blocker.execute("BEGIN IMMEDIATE")

        try:

            assert not engine.record(
                "ip_limit", 60, factory
            )

        finally:

            blocker.rollback()

    assert not events(factory)

    assert engine.snapshot()["failed"]["ip_limit"] == 1

    clock.advance(60)

    assert engine.record("ip_limit", 60, factory)


def test_sensitive_fields_not_persisted(environment):

    engine, clock, factory = environment

    assert engine.record(
        "account_limit", 900, factory
    )

    row = events(factory)[0]

    assert row["username"] == ""
    assert row["role"] == ""
    assert row["user_id"] is None
    assert row["old_value"] is None
    assert row["new_value"] is None

    assert set(json.loads(row["details"])) == {
        "version",
        "reason",
        "retry_after",
        "previously_suppressed"
    }


def test_snapshot_is_independent(environment):

    engine, clock, factory = environment

    state = engine.snapshot()

    state["observed"]["account_limit"] = 999

    assert (
        engine.snapshot()["observed"]["account_limit"]
        == 0
    )


def test_clear_resets_state(environment):

    engine, clock, factory = environment

    assert engine.record(
        "account_limit", 900, factory
    )

    engine.clear()

    state = engine.snapshot()

    for name in (
        "observed", "suppressed", "written", "failed"
    ):

        assert all(
            value == 0
            for value in state[name].values()
        )

    assert state["pending"] == 0


def test_counter_saturation():

    assert SecurityTelemetry._increment(
        MAX_COUNTER
    ) == MAX_COUNTER


def test_api_rejection_creates_telemetry(api_client):

    client = api_client["client"]

    credentials = {
        "name": "telemetry_unknown_account",
        "password": "InvalidPassword123!"
    }

    for _ in range(5):

        response = client.post(
            "/api/login", json=credentials
        )

        assert response.status_code == 401

    for _ in range(3):

        response = client.post(
            "/api/login", json=credentials
        )

        assert response.status_code == 429
        assert int(response.headers["Retry-After"]) >= 1

    rows = events(
        lambda: db(api_client["database"])
    )

    assert len(rows) == 1
    assert rows[0]["target_id"] == "account_limit"

    serialized = json.dumps(rows)

    assert credentials["name"] not in serialized
    assert credentials["password"] not in serialized


def test_api_telemetry_failure_preserves_429(api_client):

    client = api_client["client"]

    credentials = {
        "name": "telemetry_failure_account",
        "password": "InvalidPassword123!"
    }

    for _ in range(5):

        assert client.post(
            "/api/login", json=credentials
        ).status_code == 401

    with patch.object(
        security_telemetry,
        "record",
        side_effect=RuntimeError("Telemetry unavailable")
    ):

        response = client.post(
            "/api/login", json=credentials
        )

    assert response.status_code == 429

    assert int(response.headers["Retry-After"]) >= 1

    assert response.json()["detail"] == (
        "Login temporarily restricted"
    )
