import ast

from pathlib import Path
from types import SimpleNamespace

import pytest

from fastapi import HTTPException

from backend.authentication import auth as auth_module
from backend.authentication import users as users_module

from backend.authentication.auth import sessions
from backend.database.db import db


pytestmark = pytest.mark.security

PASSWORD = "SyntheticAdministratorPassword123!"


def account(api_client, name):

    with db(api_client["database"]) as connection:

        row = connection.execute(
            "SELECT * FROM users WHERE name=?",
            (name,)
        ).fetchone()

        return dict(row) if row else None


def active_admin_count(api_client):

    with db(api_client["database"]) as connection:

        return connection.execute(
            "SELECT COUNT(*) FROM users "
            "WHERE role='01' AND digest!='!disabled'"
        ).fetchone()[0]


def login(api_client, name="testadmin", password=None):

    client = api_client["client"]

    response = client.post(
        "/api/login",
        json={
            "name": name,
            "password": (
                api_client["password"]
                if password is None
                else password
            )
        }
    )

    assert response.status_code == 200

    return client, response


def create_admin(client, name="secondary_admin"):

    response = client.post(
        "/api/users",
        json={
            "name": name,
            "password": PASSWORD,
            "role": "01",
            "full_name": "Synthetic Administrator",
            "department": "Security Testing"
        }
    )

    assert response.status_code == 200


def request_for(token):

    return SimpleNamespace(
        cookies={"session": token}
    )


@pytest.mark.parametrize(
    "name, role",
    [
        ("testadmin", "01"),
        ("testviewer", "02"),
        ("testlimited", "03")
    ]
)
def test_internal_identity_contract(api_client, name, role):

    row = account(api_client, name)

    token = sessions.create(row["user_id"])

    actor = auth_module.auth(request_for(token))

    assert actor == {
        "user_id": row["user_id"],
        "name": name,
        "role": role
    }


@pytest.mark.parametrize(
    "name, role",
    [
        ("testadmin", "01"),
        ("testviewer", "02"),
        ("testlimited", "03")
    ]
)
def test_public_identity_contract(api_client, name, role):

    client, response = login(api_client, name)

    expected = {
        "name": name,
        "role": role
    }

    assert response.json() == expected

    identity = client.get("/api/me")

    assert identity.status_code == 200
    assert identity.json() == expected


@pytest.mark.parametrize(
    "name",
    [
        "testadmin",
        "TESTADMIN",
        " TestAdmin "
    ]
)
def test_administrator_self_deactivation(api_client, name):

    client, _ = login(api_client)

    before = account(api_client, "testadmin")
    count_before = active_admin_count(api_client)

    response = client.post(
        "/api/users/deactivate",
        json={"name": name}
    )

    assert response.status_code == 400

    assert account(api_client, "testadmin") == before
    assert active_admin_count(api_client) == count_before
    assert client.get("/api/me").status_code == 200


def test_self_deactivation_uses_uuid(
    api_client, monkeypatch
):

    client, _ = login(api_client)

    before = account(api_client, "testadmin")

    original_auth = users_module.auth

    def stale_name_auth(req, admin=False):

        actor = original_auth(req, admin)

        actor["name"] = "previous_admin_name"

        return actor

    monkeypatch.setattr(
        users_module, "auth", stale_name_auth
    )

    response = client.post(
        "/api/users/deactivate",
        json={"name": "testadmin"}
    )

    assert response.status_code == 400

    assert response.json()["detail"] == (
        "Cannot deactivate own account"
    )

    assert account(api_client, "testadmin") == before


def test_last_administrator_preserved(api_client):

    client, _ = login(api_client)

    assert active_admin_count(api_client) == 1

    response = client.post(
        "/api/users/deactivate",
        json={"name": "testadmin"}
    )

    assert response.status_code == 400
    assert active_admin_count(api_client) == 1


def test_transaction_rejects_forged_actor(
    api_client, monkeypatch
):

    client, _ = login(api_client)

    viewer = account(api_client, "testviewer")
    before = account(api_client, "testadmin")

    count_before = active_admin_count(api_client)

    def simulated_actor(req, admin=False):

        return {
            "user_id": viewer["user_id"],
            "name": "testviewer",
            "role": "01"
        }

    monkeypatch.setattr(
        users_module, "auth", simulated_actor
    )

    response = client.post(
        "/api/users/deactivate",
        json={"name": "testadmin"}
    )

    assert response.status_code == 401

    assert active_admin_count(api_client) == count_before
    assert account(api_client, "testadmin") == before

    assert client.get("/api/me").status_code == 200


def test_last_administrator_independent_guard(
    api_client, monkeypatch
):
    """Isolate the final administrator invariant.

    Transaction authorization is intentionally simulated
    only in this test to exercise the independent guard.
    The real authorization boundary is tested separately.
    """

    client, _ = login(api_client)

    assert active_admin_count(api_client) == 1

    viewer = account(api_client, "testviewer")
    before = account(api_client, "testadmin")

    simulated_identity = {
        "user_id": viewer["user_id"],
        "name": "testviewer",
        "role": "01"
    }

    def simulated_actor(req, admin=False):

        return dict(simulated_identity)

    calls = []

    def simulated_transaction_authorization(
        connection, req, actor, *, admin=False
    ):

        assert connection.in_transaction
        assert admin is True
        assert actor == simulated_identity

        calls.append(True)

        return dict(simulated_identity)

    monkeypatch.setattr(
        users_module, "auth", simulated_actor
    )

    monkeypatch.setattr(
        users_module,
        "authorize_transaction",
        simulated_transaction_authorization
    )

    response = client.post(
        "/api/users/deactivate",
        json={"name": "testadmin"}
    )

    assert calls == [True]

    assert response.status_code == 400

    assert response.json()["detail"] == (
        "Cannot deactivate last administrator"
    )

    assert active_admin_count(api_client) == 1
    assert account(api_client, "testadmin") == before


def test_administrator_self_rename(api_client):

    client, _ = login(api_client)

    before = account(api_client, "testadmin")

    token = sessions.create(before["user_id"])

    response = client.post(
        "/api/users/edit",
        json={
            "old_name": "testadmin",
            "new_name": "renamed_admin"
        }
    )

    assert response.status_code == 200

    after = account(api_client, "renamed_admin")

    assert account(api_client, "testadmin") is None

    for field in [
        "user_id",
        "role",
        "salt",
        "digest"
    ]:

        assert after[field] == before[field]

    assert sessions.resolve(token) is None
    assert client.get("/api/me").status_code == 401

    client, _ = login(api_client, "renamed_admin")

    assert client.get("/api/me").json() == {
        "name": "renamed_admin",
        "role": "01"
    }

    with db(api_client["database"]) as connection:

        event = connection.execute(
            "SELECT user_id, username, target_id "
            "FROM audit_logs "
            "WHERE action='USER_UPDATED' "
            "AND target_id=?",
            (before["user_id"],)
        ).fetchone()

        assert event is not None
        assert event["user_id"] == before["user_id"]
        assert event["username"] == "renamed_admin"
        assert event["target_id"] == before["user_id"]


def test_self_rename_uses_uuid(
    api_client, monkeypatch
):

    client, _ = login(api_client)

    before = account(api_client, "testadmin")

    original_auth = users_module.auth

    def stale_name_auth(req, admin=False):

        actor = original_auth(req, admin)
        actor["name"] = "previous_admin_name"

        return actor

    monkeypatch.setattr(
        users_module, "auth", stale_name_auth
    )

    response = client.post(
        "/api/users/edit",
        json={
            "old_name": "testadmin",
            "new_name": "renamed_admin"
        }
    )

    assert response.status_code == 200

    with db(api_client["database"]) as connection:

        event = connection.execute(
            "SELECT user_id, username "
            "FROM audit_logs "
            "WHERE action='USER_UPDATED' "
            "AND target_id=?",
            (before["user_id"],)
        ).fetchone()

        assert event is not None
        assert event["user_id"] == before["user_id"]
        assert event["username"] == "renamed_admin"


def test_secondary_administrator_deactivation(api_client):

    client, _ = login(api_client)

    create_admin(client)

    assert active_admin_count(api_client) == 2

    secondary = account(api_client, "secondary_admin")

    tokens = [
        sessions.create(secondary["user_id"])
        for _ in range(3)
    ]

    response = client.post(
        "/api/users/deactivate",
        json={"name": "secondary_admin"}
    )

    assert response.status_code == 200
    assert active_admin_count(api_client) == 1

    inactive = account(api_client, "secondary_admin")

    assert inactive["digest"] == "!disabled"
    assert inactive["user_id"] == secondary["user_id"]

    assert all(
        sessions.resolve(token) is None
        for token in tokens
    )

    assert client.get("/api/me").status_code == 200


def test_administrator_reactivation_preserves_uuid(api_client):

    client, _ = login(api_client)

    create_admin(client)

    before = account(api_client, "secondary_admin")

    assert client.post(
        "/api/users/deactivate",
        json={"name": "secondary_admin"}
    ).status_code == 200

    response = client.post(
        "/api/users/activate",
        json={
            "name": "secondary_admin",
            "password": PASSWORD,
            "role": "01"
        }
    )

    assert response.status_code == 200

    after = account(api_client, "secondary_admin")

    assert after["user_id"] == before["user_id"]
    assert after["role"] == "01"
    assert after["digest"] != "!disabled"
    assert active_admin_count(api_client) == 2


@pytest.mark.parametrize(
    "name",
    ["testviewer", "testlimited"]
)
@pytest.mark.parametrize(
    "endpoint, payload",
    [
        (
            "/api/users",
            {
                "name": "unauthorized_admin",
                "password": PASSWORD,
                "role": "01"
            }
        ),
        (
            "/api/users/edit",
            {
                "old_name": "testadmin",
                "new_name": "unauthorized_rename"
            }
        ),
        (
            "/api/users/deactivate",
            {"name": "testadmin"}
        ),
        (
            "/api/users/activate",
            {
                "name": "testadmin",
                "password": PASSWORD,
                "role": "01"
            }
        ),
        (
            "/api/users/reset-password",
            {
                "name": "testadmin",
                "password": PASSWORD
            }
        )
    ]
)
def test_non_admin_mutations_denied(
    api_client, name, endpoint, payload
):

    client, _ = login(api_client, name)

    before = account(api_client, "testadmin")
    count_before = active_admin_count(api_client)

    response = client.post(endpoint, json=payload)

    assert response.status_code == 403

    assert account(api_client, "testadmin") == before
    assert active_admin_count(api_client) == count_before

    assert account(
        api_client, "unauthorized_admin"
    ) is None

    assert account(
        api_client, "unauthorized_rename"
    ) is None


@pytest.mark.parametrize(
    "name",
    ["testviewer", "testlimited"]
)
def test_internal_admin_authorization(api_client, name):

    row = account(api_client, name)

    token = sessions.create(row["user_id"])

    with pytest.raises(HTTPException) as error:

        auth_module.auth(
            request_for(token), admin=True
        )

    assert error.value.status_code == 403


@pytest.mark.parametrize(
    "function_name",
    ["deactivate_user", "edit_user"]
)
def test_uuid_guard_structure(function_name):

    source = Path(
        "backend/authentication/users.py"
    ).read_text(encoding="utf-8-sig")

    tree = ast.parse(source)

    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == function_name
    )

    comparisons = [
        ast.unparse(node)
        for node in ast.walk(function)
        if isinstance(node, ast.Compare)
    ]

    assert any(
        "actor['user_id']" in comparison
        for comparison in comparisons
    )

    assert not any(
        "actor['name']" in comparison
        for comparison in comparisons
    )
