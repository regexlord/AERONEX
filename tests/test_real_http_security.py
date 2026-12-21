import socket
import threading
import time

from pathlib import Path

import httpx
import pytest
import uvicorn

from backend.config import DATA
from backend.database.db import db


pytestmark = [
    pytest.mark.security,
    pytest.mark.integration
]


@pytest.fixture
def network_environment(api_client, test_environment):

    from main import app

    database = Path(
        api_client["database"]
    ).resolve()

    assert database.is_relative_to(
        Path(test_environment["root"]).resolve()
    ) or database.is_relative_to(
        Path(api_client["files"]).resolve().parent
    )

    assert database != (
        DATA / "data.db"
    ).resolve()

    listener = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    listener.bind(("127.0.0.1", 0))
    listener.listen(32)

    port = listener.getsockname()[1]

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        proxy_headers=False,
        forwarded_allow_ips="",
        log_level="warning",
        access_log=False,
        lifespan="off",
        timeout_keep_alive=2
    )

    server = uvicorn.Server(config)

    failures = []

    def run():

        try:
            server.run(sockets=[listener])
        except BaseException as error:
            failures.append(error)

    thread = threading.Thread(
        target=run,
        daemon=True
    )

    thread.start()

    try:

        deadline = time.monotonic() + 10

        while not server.started:

            if failures or not thread.is_alive():
                raise RuntimeError(
                    "Isolated HTTP server failed"
                )

            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "HTTP startup timeout"
                )

            time.sleep(0.02)

        with httpx.Client(
            base_url=f"http://127.0.0.1:{port}",
            timeout=10,
            trust_env=False
        ) as client:

            yield {
                "client": client,
                "password": api_client["password"],
                "database": database
            }

    finally:

        server.should_exit = True
        thread.join(timeout=10)

        if thread.is_alive():

            server.force_exit = True
            thread.join(timeout=5)

        listener.close()

        assert not thread.is_alive()
        assert not failures


def test_real_http_anonymous_access(network_environment):

    client = network_environment["client"]

    assert client.get("/").status_code == 200
    assert client.get("/api/me").status_code == 401
    assert client.get("/api/records").status_code == 401
    assert client.get("/api/users").status_code == 401


@pytest.mark.parametrize(
    "username, role",
    [
        ("testadmin", "01"),
        ("testviewer", "02"),
        ("testlimited", "03")
    ]
)
def test_real_http_login_logout(
    network_environment, username, role
):

    client = network_environment["client"]

    response = client.post(
        "/api/login",
        json={
            "name": username,
            "password": network_environment["password"]
        }
    )

    assert response.status_code == 200
    assert response.json()["role"] == role

    cookie = response.headers["set-cookie"].lower()

    assert "httponly" in cookie
    assert "samesite=strict" in cookie

    assert client.get("/api/me").status_code == 200

    assert client.post(
        "/api/logout"
    ).status_code == 200

    assert client.get("/api/me").status_code == 401


def test_real_http_account_limit(network_environment):

    client = network_environment["client"]

    credentials = {
        "name": "synthetic_network_account",
        "password": "InvalidSyntheticPassword123!"
    }

    for _ in range(5):

        assert client.post(
            "/api/login",
            json=credentials
        ).status_code == 401

    response = client.post(
        "/api/login",
        json=credentials
    )

    assert response.status_code == 429

    assert int(
        response.headers["Retry-After"]
    ) >= 1

    assert client.get("/api/me").status_code == 401


def test_real_http_proxy_headers_do_not_bypass_account_limit(
    network_environment
):

    client = network_environment["client"]

    credentials = {
        "name": "synthetic_proxy_account",
        "password": "InvalidSyntheticPassword123!"
    }

    for _ in range(5):

        assert client.post(
            "/api/login",
            json=credentials
        ).status_code == 401

    response = client.post(
        "/api/login",
        json=credentials,
        headers={
            "X-Forwarded-For": "192.0.2.10",
            "X-Real-IP": "192.0.2.10",
            "Forwarded": "for=192.0.2.10"
        }
    )

    assert response.status_code == 429


def test_real_http_proxy_headers_are_not_trusted(
    network_environment, monkeypatch
):

    from backend.authentication import auth

    client = network_environment["client"]

    observed = []

    original = auth.login_rate_limiter.attempt

    def observe(username, client_ip):

        observed.append(client_ip)

        return original(username, client_ip)

    monkeypatch.setattr(
        auth.login_rate_limiter,
        "attempt",
        observe
    )

    response = client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": network_environment["password"]
        },
        headers={
            "X-Forwarded-For": "192.0.2.20",
            "X-Real-IP": "192.0.2.20",
            "Forwarded": "for=192.0.2.20"
        }
    )

    assert response.status_code == 200
    assert observed == ["127.0.0.1"]


@pytest.mark.parametrize(
    "size",
    [16385, 32768]
)
def test_real_http_oversized_request(
    network_environment, size
):

    client = network_environment["client"]

    response = client.post(
        "/api/login",
        content=b"x" * size,
        headers={
            "Content-Type": "application/json"
        }
    )

    assert response.status_code == 413

    assert response.headers[
        "Cache-Control"
    ] == "no-store"


def test_real_http_chunked_request(network_environment):

    client = network_environment["client"]

    def chunks():

        yield b"x" * 8192
        yield b"y" * 8192
        yield b"z"

    response = client.post(
        "/api/login",
        content=chunks(),
        headers={
            "Content-Type": "application/json"
        }
    )

    assert response.status_code == 413


def test_real_http_recovery_after_rejection(
    network_environment
):

    client = network_environment["client"]

    assert client.post(
        "/api/login",
        content=b"x" * 20000
    ).status_code == 413

    assert client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": network_environment["password"]
        }
    ).status_code == 200


def test_real_http_telemetry_persistence(
    network_environment
):

    client = network_environment["client"]

    credentials = {
        "name": "synthetic_network_telemetry",
        "password": "InvalidSyntheticPassword123!"
    }

    for _ in range(5):

        assert client.post(
            "/api/login",
            json=credentials
        ).status_code == 401

    for _ in range(3):

        assert client.post(
            "/api/login",
            json=credentials
        ).status_code == 429

    with db(network_environment["database"]) as connection:

        rows = connection.execute(
            "SELECT * FROM audit_logs WHERE action=?",
            ("LOGIN_RATE_LIMITED",)
        ).fetchall()

        assert len(rows) == 1
        assert rows[0]["target_id"] == "account_limit"
        assert rows[0]["result"] == "denied"

        assert credentials["name"] not in str(dict(rows[0]))
        assert credentials["password"] not in str(dict(rows[0]))

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert not connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()
