import importlib
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from backend.database.db import db
from backend.authentication.auth import sessions
from backend.s1000d import routes
PATHS = ('/api/s1000d/modules', '/api/s1000d/modules/missing/revisions', '/api/s1000d/revisions/missing', '/api/s1000d/revisions/missing/xml')

@pytest.fixture
def environment(api_client, monkeypatch):
    database = api_client['database']
    monkeypatch.setattr(routes, 'db', lambda: db(database))
    yield (api_client, api_client['client'])

def login(environment, name):
    api, client = environment
    response = api['client'].post('/api/login', json={'name': name, 'password': api['password']})
    assert response.status_code == 200, 'Login failed with HTTP ' + str(response.status_code)
    expected_roles = {'testadmin': '01', 'testviewer': '02', 'testlimited': '03'}
    assert response.json()['role'] == expected_roles[name]
    token = api['client'].cookies.get('session')
    assert type(token) is str and token
    client.cookies.set('session', token)
    return token

@pytest.mark.parametrize('path', PATHS)
def test_missing_session(environment, path):
    _, client = environment
    response = client.get(path)
    assert response.status_code == 401

@pytest.mark.parametrize('path', PATHS)
def test_invalid_session(environment, path):
    _, client = environment
    client.cookies.set('session', 'invalid-token')
    response = client.get(path)
    assert response.status_code == 401

@pytest.mark.parametrize('path', PATHS)
@pytest.mark.parametrize('name', ['testviewer', 'testlimited'])
def test_non_admin_denied(environment, path, name):
    _, client = environment
    login(environment, name)
    response = client.get(path)
    assert response.status_code == 403

def test_real_admin_module_list(environment):
    _, client = environment
    login(environment, 'testadmin')
    response = client.get(PATHS[0])
    assert response.status_code == 200
    assert isinstance(response.json(), list)
    assert response.headers['cache-control'] == 'no-store'

def test_real_admin_revision_list(environment):
    _, client = environment
    login(environment, 'testadmin')
    response = client.get(PATHS[1])
    assert response.status_code == 200
    assert response.json() == []

@pytest.mark.parametrize('path', PATHS[2:])
def test_missing_resource_sanitized(environment, path):
    _, client = environment
    login(environment, 'testadmin')
    response = client.get(path)
    assert response.status_code == 503
    assert response.json() == {'detail': 'Operation unavailable'}

@pytest.mark.parametrize('path', PATHS)
def test_revoked_session(environment, path):
    _, client = environment
    token = login(environment, 'testadmin')
    sessions.revoke(token)
    response = client.get(path)
    assert response.status_code == 401

@pytest.mark.parametrize('path', PATHS)
def test_demoted_admin(environment, path):
    api, client = environment
    login(environment, 'testadmin')
    connection = db(api['database'])
    try:
        connection.execute('UPDATE users SET role=? WHERE name=?', ('02', 'testadmin'))
        connection.commit()
    finally:
        connection.close()
    response = client.get(path)
    assert response.status_code == 403

@pytest.mark.parametrize('path', PATHS)
def test_disabled_admin(environment, path):
    api, client = environment
    login(environment, 'testadmin')
    connection = db(api['database'])
    try:
        connection.execute('UPDATE users SET digest=? WHERE name=?', ('!disabled', 'testadmin'))
        connection.commit()
    finally:
        connection.close()
    response = client.get(path)
    assert response.status_code == 401


from backend.permissions.api_policy import (
    AccessLevel,
    CredentialMode,
    Operation,
    ResourceGuard,
    get_api_policy,
    role_is_eligible,
    ApiPolicyError,
)

from backend.permissions.effective_route_binding import (
    iter_effective_routes,
)

from backend.s1000d import session_services

TEMPLATES = (
    "/api/s1000d/modules",
    "/api/s1000d/modules/{module_id}/revisions",
    "/api/s1000d/revisions/{revision_id}",
    "/api/s1000d/revisions/{revision_id}/xml",
)


@pytest.mark.parametrize("template", TEMPLATES)
def test_central_policy_contract(template):

    policy = get_api_policy("GET", template)

    assert policy.access is AccessLevel.ADMIN
    assert policy.credentials is CredentialMode.COOKIE
    assert policy.operation is Operation.READ
    assert policy.resource_guard is ResourceGuard.NONE

    assert role_is_eligible(policy, "01")
    assert not role_is_eligible(policy, "02")
    assert not role_is_eligible(policy, "03")
    assert not role_is_eligible(policy, "invalid")


@pytest.mark.parametrize("template", TEMPLATES)
def test_unregistered_write_policy(template):

    with pytest.raises(ApiPolicyError):
        get_api_policy("POST", template)


@pytest.mark.parametrize("template", TEMPLATES)
def test_effective_production_registration(
    environment, template
):

    import main

    matches = [
        original
        for original, path, methods
        in iter_effective_routes(main.app)
        if path == template and "GET" in methods
    ]

    assert len(matches) == 1

    assert matches[0].endpoint.__module__ == (
        "backend.s1000d.routes"
    )


@pytest.mark.parametrize("path", PATHS)
def test_binding_failure_blocks_service(
    environment, monkeypatch, path
):

    _, client = environment

    login(environment, "testadmin")

    def deny(*args, **kwargs):
        from fastapi import HTTPException
        raise HTTPException(403, "Access denied")

    def unexpected(*args, **kwargs):
        pytest.fail("Service reached after binding denial")

    monkeypatch.setattr(
        routes,
        "require_effective_route_binding",
        deny,
    )

    for name in (
        "list_session_modules",
        "list_session_revisions",
        "get_session_revision",
        "get_session_revision_xml",
    ):
        monkeypatch.setattr(
            session_services,
            name,
            unexpected,
        )

    response = client.get(path)

    assert response.status_code == 403


@pytest.mark.parametrize("path", PATHS)
def test_missing_policy_blocks_service(
    environment, monkeypatch, path
):

    _, client = environment

    login(environment, "testadmin")

    def missing(*args, **kwargs):
        raise ApiPolicyError("Unknown API policy")

    def unexpected(*args, **kwargs):
        pytest.fail("Service reached without policy")

    monkeypatch.setattr(
        routes,
        "get_api_policy",
        missing,
    )

    for name in (
        "list_session_modules",
        "list_session_revisions",
        "get_session_revision",
        "get_session_revision_xml",
    ):
        monkeypatch.setattr(
            session_services,
            name,
            unexpected,
        )

    response = client.get(path)

    assert response.status_code == 403
