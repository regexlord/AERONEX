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
    app = FastAPI()
    app.include_router(routes.router)
    with TestClient(app) as client:
        yield (api_client, client)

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
