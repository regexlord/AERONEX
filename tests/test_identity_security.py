import pytest

from fastapi import HTTPException

from backend.authentication.validation import (
    IDENTITY_POLICY_VERSION,
    validate_username,
    normalize_username,
    validate_full_name,
    validate_department,
    username_exists
)

from backend.database.db import db


pytestmark = pytest.mark.security


def test_identity_policy_version():

    assert IDENTITY_POLICY_VERSION == "2.0.0"


@pytest.mark.parametrize(
    "value, expected",
    [
        ("admin", "admin"),
        ("ADMIN", "admin"),
        (" Admin001 ", "admin001"),
        ("Viewer_001", "viewer_001"),
        ("Limited-001", "limited-001"),
        ("engineering.user", "engineering.user"),
        ("a1", "a1"),
        ("a" * 64, "a" * 64),
        (" " * 254 + "ab", "ab"),
        ("12345", "12345")
    ]
)
def test_valid_username(value, expected):

    assert validate_username(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "a",
        "a" * 65,
        " " * 257,
        "user name",
        "user__name",
        "user..name",
        "user--name",
        "user._name",
        "_admin",
        "admin_",
        ".admin",
        "admin.",
        "-admin",
        "admin-",
        "admin/",
        "admin\\name",
        "admin\n",
        "\tadmin",
        "admin\x00",
        "admin\x7f",
        "\u212aadmin",
        "\u0130admin",
        "\u0131admin",
        "\u00dfadmin",
        "\uff41dmin",
        "\u00a0admin",
        "admin\u200b",
        "admin\u202e",
        "\ud800",
        None,
        123,
        True,
        [],
        {}
    ]
)
def test_invalid_username(value):

    with pytest.raises(HTTPException) as error:

        validate_username(value)

    assert error.value.status_code == 400


def test_normalization_is_idempotent():

    name = validate_username(" Engineering.User ")

    assert normalize_username(name) == name
    assert validate_username(name) == name


@pytest.mark.parametrize(
    "value",
    [
        "",
        "Cagri Ozturk",
        "\u00c7a\u011fr\u0131 \u00d6zt\u00fcrk",
        "\u0418\u0432\u0430\u043d",
        "a" * 150
    ]
)
def test_valid_full_name(value):

    assert validate_full_name(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "Ar-Ge",
        "Elektrik Elektronik",
        "M\u00fchendislik",
        "a" * 100
    ]
)
def test_valid_department(value):

    assert validate_department(value) == value


@pytest.mark.parametrize(
    "function, value",
    [
        (validate_full_name, "a" * 151),
        (validate_department, "a" * 101),
        (validate_full_name, "name\x00"),
        (validate_full_name, "name\n"),
        (validate_department, "department\t"),
        (validate_department, "\u202e"),
        (validate_full_name, "\u200b"),
        (validate_full_name, "\ud800"),
        (validate_full_name, None),
        (validate_department, 123),
        (validate_full_name, []),
        (validate_department, {})
    ]
)
def test_invalid_profile(function, value):

    with pytest.raises(HTTPException) as error:

        function(value)

    assert error.value.status_code == 400


def test_profile_whitespace_normalization():

    assert validate_full_name("  Test Engineer  ") == (
        "Test Engineer"
    )

    assert validate_department("  Engineering  ") == (
        "Engineering"
    )


def test_username_lookup_normalization(api_client):

    with db(api_client["database"]) as connection:

        assert username_exists(connection, "testadmin")

        assert username_exists(
            connection, " TESTADMIN "
        )

        assert not username_exists(
            connection, "missing-account"
        )


@pytest.mark.parametrize(
    "username",
    [
        "TESTADMIN",
        " testadmin ",
        "TestAdmin"
    ]
)
def test_api_valid_login_alias(api_client, username):

    response = api_client["client"].post(
        "/api/login",
        json={
            "name": username,
            "password": api_client["password"]
        }
    )

    assert response.status_code == 200
    assert response.json()["role"] == "01"


@pytest.mark.parametrize(
    "username",
    [
        "testadm\u0131n",
        "testadm\u0130n",
        "\uff54estadmin",
        "\u00a0testadmin",
        "testadmin\u200b",
        "testadmin\n",
        "\ttestadmin",
        "testadmin\x00",
        "testadmin\x7f",
        "a" * 65,
        "a" * 257
    ]
)
def test_api_invalid_login_identity(api_client, username):

    client = api_client["client"]

    response = client.post(
        "/api/login",
        json={
            "name": username,
            "password": api_client["password"]
        }
    )

    assert response.status_code == 401
    assert "set-cookie" not in response.headers
    assert client.get("/api/me").status_code == 401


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


def account_snapshot(api_client):

    with db(api_client["database"]) as connection:

        return [
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM users ORDER BY name"
            )
        ]


@pytest.mark.parametrize(
    "username",
    [
        "\u212aengineer",
        "\u0130engineer",
        "\u0131engineer",
        "\uff41dmin",
        "new user",
        "new__user",
        "newuser\n",
        "a" * 65
    ]
)
def test_api_invalid_account_creation(api_client, username):

    client = login_admin(api_client)

    before = account_snapshot(api_client)

    response = client.post(
        "/api/users",
        json={
            "name": username,
            "password": "SyntheticPassword123!",
            "role": "02",
            "full_name": "Test Engineer",
            "department": "Engineering"
        }
    )

    assert response.status_code == 400

    assert account_snapshot(api_client) == before


@pytest.mark.parametrize(
    "field, value",
    [
        ("full_name", "a" * 151),
        ("department", "a" * 101),
        ("full_name", "name\x00"),
        ("full_name", "name\n"),
        ("department", "department\t"),
        ("department", "\u202e")
    ]
)
def test_api_invalid_account_profile(
    api_client, field, value
):

    client = login_admin(api_client)

    before = account_snapshot(api_client)

    payload = {
        "name": "identity_test_user",
        "password": "SyntheticPassword123!",
        "role": "02",
        "full_name": "Test Engineer",
        "department": "Engineering"
    }

    payload[field] = value

    response = client.post(
        "/api/users", json=payload
    )

    assert response.status_code == 400

    assert account_snapshot(api_client) == before


def test_api_invalid_identity_rate_limiting(api_client):

    client = api_client["client"]

    credentials = {
        "name": "invalid\u200bidentity",
        "password": "SyntheticPassword123!"
    }

    for _ in range(5):

        assert client.post(
            "/api/login", json=credentials
        ).status_code == 401

    response = client.post(
        "/api/login", json=credentials
    )

    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) >= 1
