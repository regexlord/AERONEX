
import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from backend.permissions.api_policy import (
    AccessLevel,
    CredentialMode,
    Operation,
    ResourceGuard,
    get_api_policy,
)

from backend.documents import policy_secure_file_http as delivery


@pytest.mark.parametrize("mode", ["preview", "download"])
def test_independent_policy_contract(mode):
    desktop = get_api_policy(
        "GET",
        "/api/desktop-files/{record_id}/" + mode,
    )

    bearer = get_api_policy(
        "GET",
        "/api/secure-files/{record_id}/" + mode,
    )

    assert desktop.credentials is CredentialMode.COOKIE
    assert bearer.credentials is CredentialMode.BEARER

    for policy in (desktop, bearer):
        assert policy.access is AccessLevel.RECORD_PROTECTED
        assert policy.operation is Operation.READ
        assert policy.resource_guard is ResourceGuard.FILE


@pytest.fixture
def adapter(monkeypatch, tmp_path):
    calls = []

    from starlette.responses import JSONResponse

    def capture(connection_context, token, record_id, storage_root, mode):
        calls.append((token, record_id, mode))
        return JSONResponse({"adapter": "reached"})

    def forbidden_database():
        raise AssertionError("Adapter unit test opened database")

    monkeypatch.setattr(
        delivery,
        "AuthorizedFileResponse",
        capture,
    )

    app = FastAPI()

    app.include_router(
        delivery.create_desktop_file_router(
            forbidden_database,
            tmp_path,
            cookie_name="session",
        )
    )

    app.include_router(
        delivery.create_policy_secure_file_router(
            forbidden_database,
            tmp_path,
            cookie_name="session",
        )
    )

    with TestClient(app) as client:
        yield client, calls


@pytest.mark.parametrize("mode", ["preview", "download"])
def test_cookie_adapter_forwards_only_valid_credential(adapter, mode):
    client, calls = adapter

    response = client.get(
        "/api/desktop-files/7/" + mode,
        headers={"Cookie": "session=fixture-token"},
    )

    assert response.status_code == 200
    assert calls == [("fixture-token", 7, mode)]


@pytest.mark.parametrize("mode", ["preview", "download"])
@pytest.mark.parametrize("headers,query", [
    ({}, ""),
    ({"Authorization": "Bearer fixture-token"}, ""),
    ({"Cookie": "session=a; session=b"}, ""),
    ({"Cookie": "session="}, ""),
    ({"Cookie": "session=fixture-token",
      "Authorization": "Bearer other-token"}, ""),
    ({"Cookie": "session=fixture-token"}, "?token=other"),
    ({"Cookie": "session=fixture-token"}, "?session=other"),
    ({"Cookie": "session=fixture-token"}, "?access_token=other"),
])
def test_desktop_rejects_invalid_credentials(adapter, mode, headers, query):
    client, calls = adapter

    response = client.get(
        "/api/desktop-files/7/" + mode + query,
        headers=headers,
    )

    assert response.status_code == 401
    assert not calls


@pytest.mark.parametrize("mode", ["preview", "download"])
def test_bearer_route_unchanged(adapter, mode):
    client, calls = adapter

    response = client.get(
        "/api/secure-files/7/" + mode,
        headers={"Authorization": "Bearer fixture-token"},
    )

    assert response.status_code == 200
    assert calls == [("fixture-token", 7, mode)]

    calls.clear()

    response = client.get(
        "/api/secure-files/7/" + mode,
        headers={"Cookie": "session=fixture-token"},
    )

    assert response.status_code == 401
    assert not calls


@pytest.mark.parametrize("mode", ["preview", "download"])
def test_noncanonical_record_id_denied(adapter, mode):
    client, calls = adapter

    response = client.get(
        "/api/desktop-files/007/" + mode,
        headers={"Cookie": "session=fixture-token"},
    )

    assert response.status_code == 403
    assert not calls
