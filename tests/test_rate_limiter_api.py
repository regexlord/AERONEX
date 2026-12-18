import ast

from pathlib import Path

import pytest

from backend.authentication import auth as auth_module

from backend.authentication.rate_limiter import (
    LoginRateLimiter
)

from backend.authentication.sessions import (
    session_manager
)


pytestmark = [
    pytest.mark.security,
    pytest.mark.integration
]


class Clock:

    def __init__(self):
        self.value = 1000.0

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


@pytest.fixture
def limiter(monkeypatch):

    clock = Clock()

    engine = LoginRateLimiter(clock=clock)

    monkeypatch.setattr(
        auth_module,
        "login_rate_limiter",
        engine
    )

    yield engine, clock

    assert engine.snapshot()["active_attempts"] == 0


def login(
    api_client,
    username="testadmin",
    password=None,
    headers=None
):

    if password is None:
        password = api_client["password"]

    return api_client["client"].post(
        "/api/login",
        json={
            "name": username,
            "password": password
        },
        headers=headers or {}
    )


def fail_login(api_client, username="testadmin"):

    response = login(
        api_client,
        username,
        "DefinitelyWrongPassword123!"
    )

    assert response.status_code == 401

    return response


def assert_limited(response):

    assert response.status_code == 429

    retry_after = response.headers.get("Retry-After")

    assert retry_after is not None
    assert retry_after.isdigit()
    assert int(retry_after) >= 1

    assert response.json()["detail"] == (
        "Login temporarily restricted"
    )

    return int(retry_after)


def test_account_failure_threshold(
    api_client, limiter
):

    for _ in range(5):
        fail_login(api_client)

    response = login(api_client)

    assert assert_limited(response) == 900


def test_blocked_account_creates_no_session(
    api_client, limiter
):

    for _ in range(5):
        fail_login(api_client)

    before = session_manager.snapshot()

    response = login(api_client)

    assert_limited(response)

    assert session_manager.snapshot() == before

    assert api_client["client"].get(
        "/api/me"
    ).status_code == 401


@pytest.mark.parametrize(
    "username",
    ["TESTADMIN", "TestAdmin", " testadmin "]
)
def test_account_alias_cannot_bypass_limit(
    api_client, limiter, username
):

    for _ in range(5):
        fail_login(api_client)

    assert_limited(
        login(api_client, username)
    )


@pytest.mark.parametrize(
    "elapsed, expected",
    [(0, 900), (450, 450), (899, 1)]
)
def test_retry_after_boundary(
    api_client, limiter, elapsed, expected
):

    engine, clock = limiter

    for _ in range(5):
        fail_login(api_client)

    clock.advance(elapsed)

    assert assert_limited(
        login(api_client)
    ) == expected


@pytest.mark.parametrize("elapsed", [900, 901])
def test_account_lock_expiration(
    api_client, limiter, elapsed
):

    engine, clock = limiter

    for _ in range(5):
        fail_login(api_client)

    clock.advance(elapsed)

    assert login(api_client).status_code == 200

    assert api_client["client"].get(
        "/api/me"
    ).status_code == 200


@pytest.mark.parametrize(
    "username",
    ["testviewer", "testlimited"]
)
def test_other_accounts_remain_available(
    api_client, limiter, username
):

    for _ in range(5):
        fail_login(api_client)

    assert_limited(login(api_client))

    assert login(
        api_client, username
    ).status_code == 200


def test_success_resets_account_failures(
    api_client, limiter
):

    for _ in range(4):
        fail_login(api_client)

    assert login(api_client).status_code == 200

    assert api_client["client"].post(
        "/api/logout"
    ).status_code == 200

    for _ in range(4):
        fail_login(api_client)

    assert login(api_client).status_code == 200


def test_unknown_account_is_rate_limited(
    api_client, limiter
):

    username = "nonexistent_rate_test_user"

    for _ in range(5):
        fail_login(api_client, username)

    response = login(
        api_client,
        username,
        "DefinitelyWrongPassword123!"
    )

    assert_limited(response)


def test_unknown_and_known_failure_responses_match(
    api_client, limiter
):

    known = fail_login(api_client)

    unknown = fail_login(
        api_client,
        "nonexistent_rate_test_user"
    )

    assert known.json() == unknown.json()


def test_ip_limit_across_accounts(
    api_client, monkeypatch
):

    engine = LoginRateLimiter(
        ip_limit=3,
        clock=Clock()
    )

    monkeypatch.setattr(
        auth_module,
        "login_rate_limiter",
        engine
    )

    for index in range(3):

        fail_login(
            api_client,
            f"unknown_user_{index}"
        )

    assert assert_limited(
        login(api_client)
    ) == 60


@pytest.mark.parametrize(
    "header",
    [
        "X-Forwarded-For",
        "X-Real-IP",
        "Forwarded"
    ]
)
def test_forged_proxy_header_does_not_bypass_ip_limit(
    api_client, monkeypatch, header
):

    engine = LoginRateLimiter(
        ip_limit=2,
        clock=Clock()
    )

    monkeypatch.setattr(
        auth_module,
        "login_rate_limiter",
        engine
    )

    for index in range(2):

        response = login(
            api_client,
            f"unknown_user_{index}",
            "DefinitelyWrongPassword123!",
            headers={
                header: f"192.0.2.{index + 1}"
            }
        )

        assert response.status_code == 401

    response = login(
        api_client,
        headers={header: "192.0.2.100"}
    )

    assert_limited(response)


def test_ip_window_expiration(
    api_client, monkeypatch
):

    clock = Clock()

    engine = LoginRateLimiter(
        ip_limit=1,
        clock=clock
    )

    monkeypatch.setattr(
        auth_module,
        "login_rate_limiter",
        engine
    )

    fail_login(api_client)

    assert_limited(login(api_client))

    clock.advance(60)

    assert login(api_client).status_code == 200


def test_success_does_not_reset_ip_limit(
    api_client, monkeypatch
):

    engine = LoginRateLimiter(
        ip_limit=2,
        clock=Clock()
    )

    monkeypatch.setattr(
        auth_module,
        "login_rate_limiter",
        engine
    )

    assert login(api_client).status_code == 200

    assert api_client["client"].post(
        "/api/logout"
    ).status_code == 200

    assert login(api_client).status_code == 200

    assert_limited(login(api_client))


@pytest.mark.parametrize(
    "length", [257, 512, 4096]
)
def test_oversized_username_rejected(
    api_client, limiter, length
):

    response = login(
        api_client,
        "x" * length
    )

    assert response.status_code == 401

    assert api_client["client"].get(
        "/api/me"
    ).status_code == 401


def test_oversized_usernames_share_bounded_key(
    api_client, limiter
):

    engine, clock = limiter

    for index in range(5):

        response = login(
            api_client,
            str(index) + "x" * 300
        )

        assert response.status_code == 401

    assert engine.snapshot()["account_keys"] == 1

    assert_limited(
        login(api_client, "y" * 300)
    )


def test_concurrency_limit_http_response(
    api_client, monkeypatch
):

    engine = LoginRateLimiter(
        max_concurrent=1,
        clock=Clock()
    )

    monkeypatch.setattr(
        auth_module,
        "login_rate_limiter",
        engine
    )

    with engine.attempt(
        "reserved_user", "192.0.2.1"
    ):

        assert assert_limited(
            login(api_client)
        ) == 1

    assert login(api_client).status_code == 200


def test_internal_error_releases_capacity(
    api_client, limiter, monkeypatch
):

    engine, clock = limiter

    original = auth_module._login_verified

    def broken(*args, **kwargs):
        raise RuntimeError("Synthetic internal error")

    monkeypatch.setattr(
        auth_module,
        "_login_verified",
        broken
    )

    with pytest.raises(
        RuntimeError,
        match="Synthetic internal error"
    ):

        login(api_client)

    assert engine.snapshot()["active_attempts"] == 0

    assert engine.snapshot()["blocked_accounts"] == 0

    monkeypatch.setattr(
        auth_module,
        "_login_verified",
        original
    )

    assert login(api_client).status_code == 200


def test_desktop_disables_proxy_header_trust():

    source = Path("desktop.py").read_text(
        encoding="utf-8-sig"
    )

    tree = ast.parse(source)

    configs = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and ast.unparse(node.func) == "uvicorn.Config"
    ]

    assert len(configs) == 1

    keywords = {
        keyword.arg: keyword.value
        for keyword in configs[0].keywords
    }

    assert keywords["proxy_headers"].value is False

    assert keywords["host"].value == "127.0.0.1"
