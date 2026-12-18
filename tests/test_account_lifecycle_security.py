import ast
import hmac

from pathlib import Path

import pytest

from fastapi import HTTPException

from backend.authentication.passwords import (
    prepare_new_credentials,
    digest
)

from backend.authentication.auth import sessions
from backend.database.db import db


pytestmark = pytest.mark.security

PASSWORD = "SyntheticLifecyclePassword123!"
NEW_PASSWORD = "SyntheticReplacementPassword456!"


@pytest.mark.parametrize(
    "password",
    [
        "a" * 15,
        "a" * 128,
        PASSWORD,
        "Secure\u00c7a\u011fr\u0131Password123!",
        "  Secure Password 123!  "
    ]
)
def test_credential_preparation(password):

    salt, value = prepare_new_credentials(password)

    assert len(salt) == 32
    assert len(value) == 64

    assert len(bytes.fromhex(salt)) == 16
    assert len(bytes.fromhex(value)) == 32

    assert hmac.compare_digest(
        value, digest(password, salt)
    )


@pytest.mark.parametrize(
    "password",
    [
        "",
        "a" * 14,
        "a" * 129,
        None,
        123,
        True,
        [],
        {},
        "\ud800" * 15
    ]
)
def test_invalid_credential_preparation(password):

    with pytest.raises(HTTPException) as error:

        prepare_new_credentials(password)

    assert error.value.status_code == 400


def test_unique_credential_salts():

    first = prepare_new_credentials(PASSWORD)
    second = prepare_new_credentials(PASSWORD)

    assert first[0] != second[0]
    assert first[1] != second[1]


@pytest.mark.parametrize(
    "function_name",
    ["adduser", "activate", "reset_password"]
)
def test_credential_lock_boundary(function_name):

    source = Path(
        "backend/authentication/users.py"
    ).read_text(encoding="utf-8-sig")

    tree = ast.parse(source)

    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == function_name
    )

    preparations = [
        node for node in ast.walk(function)
        if isinstance(node, ast.Call)
        and ast.unparse(node.func)
        == "prepare_new_credentials"
    ]

    transactions = [
        node for node in ast.walk(function)
        if isinstance(node, ast.With)
        and any(
            isinstance(item.context_expr, ast.Call)
            and ast.unparse(item.context_expr.func)
            in {
                "write_transaction",
                "coordinated_account_transaction"
            }
            for item in node.items
        )
    ]

    assert len(preparations) == 1
    assert transactions

    assert preparations[0].lineno < min(
        node.lineno for node in transactions
    )

    for transaction in transactions:

        for node in ast.walk(transaction):

            if isinstance(node, ast.Call):

                assert ast.unparse(node.func) not in {
                    "digest",
                    "save_user",
                    "prepare_new_credentials"
                }


def login_admin(api_client):

    client = api_client["client"]

    response = client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": api_client["password"]
        }
    )

    assert response.status_code == 200

    return client


def account(api_client, name):

    with db(api_client["database"]) as connection:

        row = connection.execute(
            "SELECT * FROM users WHERE name=?",
            (name,)
        ).fetchone()

        return dict(row) if row else None


def create_account(client, name="lifecycle_user"):

    response = client.post(
        "/api/users",
        json={
            "name": name,
            "password": PASSWORD,
            "role": "02",
            "full_name": "Test Engineer",
            "department": "Engineering"
        }
    )

    assert response.status_code == 200


def audit_count(api_client, action, user_id):

    with db(api_client["database"]) as connection:

        return connection.execute(
            "SELECT COUNT(*) FROM audit_logs "
            "WHERE action=? AND target_id=?",
            (action, user_id)
        ).fetchone()[0]


def test_account_creation_credentials(api_client):

    client = login_admin(api_client)

    create_account(client, " Lifecycle_User ")

    row = account(api_client, "lifecycle_user")

    assert row is not None
    assert row["user_id"]
    assert row["role"] == "02"
    assert row["full_name"] == "Test Engineer"
    assert row["department"] == "Engineering"

    assert hmac.compare_digest(
        row["digest"],
        digest(PASSWORD, row["salt"])
    )

    assert audit_count(
        api_client, "USER_CREATED", row["user_id"]
    ) == 1


def test_duplicate_creation_preserves_identity(api_client):

    client = login_admin(api_client)

    create_account(client)

    before = account(api_client, "lifecycle_user")

    response = client.post(
        "/api/users",
        json={
            "name": "LIFECYCLE_USER",
            "password": NEW_PASSWORD,
            "role": "03"
        }
    )

    assert response.status_code == 409

    assert account(
        api_client, "lifecycle_user"
    ) == before


def test_rename_preserves_identity_and_credentials(api_client):

    client = login_admin(api_client)

    create_account(client)

    before = account(api_client, "lifecycle_user")

    token = sessions.create(before["user_id"])

    response = client.post(
        "/api/users/edit",
        json={
            "old_name": " LIFECYCLE_USER ",
            "new_name": " Renamed_User "
        }
    )

    assert response.status_code == 200

    after = account(api_client, "renamed_user")

    assert account(
        api_client, "lifecycle_user"
    ) is None

    for field in [
        "user_id",
        "role",
        "salt",
        "digest",
        "full_name",
        "department"
    ]:

        assert after[field] == before[field]

    assert sessions.resolve(token) is None

    assert audit_count(
        api_client,
        "USER_UPDATED",
        before["user_id"]
    ) == 1


def test_profile_edit_preserves_session(api_client):

    client = login_admin(api_client)

    create_account(client)

    before = account(api_client, "lifecycle_user")

    token = sessions.create(before["user_id"])

    response = client.post(
        "/api/users/edit",
        json={
            "old_name": "lifecycle_user",
            "new_name": "LIFECYCLE_USER",
            "full_name": "\u00c7a\u011fr\u0131 \u00d6zt\u00fcrk",
            "department": " Ar-Ge "
        }
    )

    assert response.status_code == 200

    after = account(api_client, "lifecycle_user")

    assert after["user_id"] == before["user_id"]
    assert after["digest"] == before["digest"]
    assert after["department"] == "Ar-Ge"

    assert after["full_name"] == (
        "\u00c7a\u011fr\u0131 \u00d6zt\u00fcrk"
    )

    assert sessions.resolve(token) is not None


def test_password_reset_preserves_identity(api_client):

    client = login_admin(api_client)

    create_account(client)

    before = account(api_client, "lifecycle_user")

    tokens = [
        sessions.create(before["user_id"])
        for _ in range(3)
    ]

    response = client.post(
        "/api/users/reset-password",
        json={
            "name": " LIFECYCLE_USER ",
            "password": NEW_PASSWORD
        }
    )

    assert response.status_code == 200

    after = account(api_client, "lifecycle_user")

    assert after["user_id"] == before["user_id"]
    assert after["role"] == before["role"]
    assert after["salt"] != before["salt"]
    assert after["digest"] != before["digest"]

    assert hmac.compare_digest(
        after["digest"],
        digest(NEW_PASSWORD, after["salt"])
    )

    assert not hmac.compare_digest(
        after["digest"],
        digest(PASSWORD, after["salt"])
    )

    assert all(
        sessions.resolve(token) is None
        for token in tokens
    )

    assert audit_count(
        api_client,
        "PASSWORD_RESET",
        before["user_id"]
    ) == 1


def test_deactivation_and_reactivation(api_client):

    client = login_admin(api_client)

    create_account(client)

    before = account(api_client, "lifecycle_user")

    token = sessions.create(before["user_id"])

    response = client.post(
        "/api/users/deactivate",
        json={"name": " LIFECYCLE_USER "}
    )

    assert response.status_code == 200

    inactive = account(api_client, "lifecycle_user")

    assert inactive["digest"] == "!disabled"
    assert inactive["user_id"] == before["user_id"]
    assert sessions.resolve(token) is None

    response = client.post(
        "/api/users/activate",
        json={
            "name": " LIFECYCLE_USER ",
            "password": NEW_PASSWORD,
            "role": "02"
        }
    )

    assert response.status_code == 200

    after = account(api_client, "lifecycle_user")

    assert after["user_id"] == before["user_id"]
    assert after["role"] == before["role"]
    assert after["full_name"] == before["full_name"]
    assert after["department"] == before["department"]

    assert hmac.compare_digest(
        after["digest"],
        digest(NEW_PASSWORD, after["salt"])
    )

    assert audit_count(
        api_client,
        "USER_DEACTIVATED",
        before["user_id"]
    ) == 1

    assert audit_count(
        api_client,
        "USER_ACTIVATED",
        before["user_id"]
    ) == 1


@pytest.mark.parametrize(
    "endpoint, payload",
    [
        (
            "/api/users/activate",
            {
                "name": "lifecycle_user\u200b",
                "password": PASSWORD,
                "role": "02"
            }
        ),
        (
            "/api/users/deactivate",
            {"name": "lifecycle_user\n"}
        ),
        (
            "/api/users/reset-password",
            {
                "name": "\uff4cifecycle_user",
                "password": NEW_PASSWORD
            }
        ),
        (
            "/api/users/edit",
            {
                "old_name": "lifecycle_user",
                "new_name": "invalid__name"
            }
        ),
        (
            "/api/users/edit",
            {
                "old_name": "lifecycle_user",
                "new_name": "lifecycle_user",
                "department": "a" * 101
            }
        )
    ]
)
def test_invalid_lifecycle_request_is_non_mutating(
    api_client, endpoint, payload
):

    client = login_admin(api_client)

    create_account(client)

    before = account(api_client, "lifecycle_user")

    token = sessions.create(before["user_id"])

    response = client.post(endpoint, json=payload)

    assert response.status_code == 400

    assert account(
        api_client, "lifecycle_user"
    ) == before

    assert sessions.resolve(token) is not None


def test_activation_cannot_change_role(api_client):

    client = login_admin(api_client)

    create_account(client)

    assert client.post(
        "/api/users/deactivate",
        json={"name": "lifecycle_user"}
    ).status_code == 200

    before = account(api_client, "lifecycle_user")

    response = client.post(
        "/api/users/activate",
        json={
            "name": "lifecycle_user",
            "password": NEW_PASSWORD,
            "role": "01"
        }
    )

    assert response.status_code == 409

    assert account(
        api_client, "lifecycle_user"
    ) == before


def test_inactive_account_password_reset_rejected(api_client):

    client = login_admin(api_client)

    create_account(client)

    assert client.post(
        "/api/users/deactivate",
        json={"name": "lifecycle_user"}
    ).status_code == 200

    before = account(api_client, "lifecycle_user")

    response = client.post(
        "/api/users/reset-password",
        json={
            "name": "lifecycle_user",
            "password": NEW_PASSWORD
        }
    )

    assert response.status_code == 409

    assert account(
        api_client, "lifecycle_user"
    ) == before


def test_active_account_cannot_be_reactivated(api_client):

    client = login_admin(api_client)

    create_account(client)

    before = account(api_client, "lifecycle_user")

    response = client.post(
        "/api/users/activate",
        json={
            "name": "lifecycle_user",
            "password": NEW_PASSWORD,
            "role": "02"
        }
    )

    assert response.status_code == 409

    assert account(
        api_client, "lifecycle_user"
    ) == before


def test_coordinated_transaction_credential_boundary():

    source = Path(
        "backend/authentication/users.py"
    ).read_text(encoding="utf-8-sig")

    tree = ast.parse(source)

    helper = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "coordinated_account_transaction"
    )

    boundaries = [
        node for node in ast.walk(helper)
        if isinstance(node, ast.With)
        and any(
            isinstance(item.context_expr, ast.Call)
            and ast.unparse(item.context_expr.func)
            == "write_transaction"
            for item in node.items
        )
    ]

    assert len(boundaries) == 1

    boundary = boundaries[0]

    assert any(
        isinstance(node, ast.Yield)
        for node in ast.walk(boundary)
    )

    forbidden = {
        "digest",
        "save_user",
        "prepare_new_credentials"
    }

    for node in ast.walk(helper):

        if isinstance(node, ast.Call):

            assert ast.unparse(node.func) not in forbidden
