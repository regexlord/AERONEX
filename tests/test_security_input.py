from backend.database.provider import sqlite3
from contextlib import closing

import pytest

from test_api_documents import (
    login,
    payload,
    get_records
)

from test_api_users import user_payload


pytestmark = [
    pytest.mark.integration,
    pytest.mark.security
]


@pytest.fixture
def admin(api_client):
    return login(api_client)


def snapshot(api_client):

    with closing(
        sqlite3.connect(api_client["database"])
    ) as connection:

        return {
            table: connection.execute(
                "SELECT * FROM " + table + " ORDER BY rowid"
            ).fetchall()
            for table in (
                "users",
                "records",
                "user_permissions"
            )
        }


@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/login",
        "/api/users",
        "/api/records",
        "/api/permissions/grant"
    ]
)
def test_malformed_json_rejected(
    api_client, admin, endpoint
):

    before = snapshot(api_client)

    response = admin.post(
        endpoint,
        content=b'{"name":',
        headers={
            "Content-Type": "application/json"
        }
    )

    assert response.status_code == 422
    assert snapshot(api_client) == before


@pytest.mark.parametrize(
    "value",
    [None, [], {}, 123, True]
)
def test_invalid_record_code_type(
    api_client, admin, value
):

    before = snapshot(api_client)

    data = payload()
    data["code"] = value

    response = admin.post(
        "/api/records", json=data
    )

    assert response.status_code == 422
    assert snapshot(api_client) == before


@pytest.mark.parametrize(
    "value",
    [None, [], {}, 123, True]
)
def test_invalid_username_type(
    api_client, admin, value
):

    before = snapshot(api_client)

    data = user_payload(api_client)
    data["name"] = value

    response = admin.post(
        "/api/users", json=data
    )

    assert response.status_code == 422
    assert snapshot(api_client) == before


@pytest.mark.parametrize(
    "username",
    [
        "a",
        "a" * 65,
        "user\x00name",
        "user\nname",
        "user name",
        "user/name",
        "user\\name",
        "user..name",
        "user--name",
        "user_",
        "\u0430dmin"
    ]
)
def test_unsafe_username_rejected(
    api_client, admin, username
):

    before = snapshot(api_client)

    data = user_payload(api_client)
    data["name"] = username

    response = admin.post(
        "/api/users", json=data
    )

    assert response.status_code == 400
    assert snapshot(api_client) == before


@pytest.mark.parametrize(
    "code",
    [
        "TEST\x00",
        "TEST\n01",
        "TEST/01",
        "TEST\\01",
        "TEST--01",
        "TEST-%",
        "TEST-_",
        "TEST-\u0430",
        "TEST-'"
    ]
)
def test_unsafe_hierarchy_code_rejected(
    api_client, admin, code
):

    before = snapshot(api_client)

    response = admin.post(
        "/api/records",
        json=payload(code=code)
    )

    assert response.status_code == 400
    assert snapshot(api_client) == before


@pytest.mark.parametrize(
    "title",
    ["", " ", "\t\n"]
)
def test_blank_record_title_rejected(
    api_client, admin, title
):

    before = snapshot(api_client)

    response = admin.post(
        "/api/records",
        json=payload(title=title)
    )

    assert response.status_code == 400
    assert snapshot(api_client) == before


@pytest.mark.parametrize(
    "title",
    [
        "O'Brien technical manual",
        "Electrical 100%_test",
        "\u0130zmir \u0259 \u0410 \u4e2d",
        '<b data-test="synthetic">AERONEX</b>',
        "' OR 1=1 --"
    ]
)
def test_metadata_literal_roundtrip(
    api_client, admin, title
):

    response = admin.post(
        "/api/records",
        json=payload(
            code="INPUT",
            title=title
        )
    )

    assert response.status_code == 200

    rows = get_records(admin)

    assert len(rows) == 1
    assert rows[0]["title"] == title

    matches = get_records(admin, title)

    assert len(matches) == 1
    assert matches[0]["title"] == title

    with closing(
        sqlite3.connect(api_client["database"])
    ) as connection:

        stored = connection.execute(
            "SELECT title FROM records WHERE code=?",
            ("INPUT",)
        ).fetchone()

        assert stored[0] == title

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"


@pytest.mark.parametrize(
    "query",
    [
        "' OR 1=1 --",
        "%",
        "_",
        "\x00",
        "<b>synthetic</b>"
    ]
)
def test_record_search_is_literal(
    api_client, admin, query
):

    response = admin.post(
        "/api/records",
        json=payload(
            code="INPUT",
            title="Synthetic manual"
        )
    )

    assert response.status_code == 200

    before = snapshot(api_client)

    assert get_records(admin, query) == []
    assert len(get_records(admin)) == 1

    assert snapshot(api_client) == before


@pytest.mark.parametrize(
    "target",
    [
        "\u0661",
        "\uff11",
        "1\x00",
        "1 OR 1=1",
        "+1",
        "1e0"
    ]
)
def test_permission_identifier_rejected(
    api_client, admin, target
):

    before = snapshot(api_client)

    response = admin.post(
        "/api/permissions/grant",
        json={
            "username": "testlimited",
            "scope": "record",
            "target": target
        }
    )

    assert response.status_code == 400
    assert snapshot(api_client) == before


@pytest.mark.parametrize(
    "identifier",
    ["abc", "1.5", "1%00", "1%20OR%201=1"]
)
def test_invalid_record_path_identifier(
    api_client, admin, identifier
):

    before = snapshot(api_client)

    response = admin.get(
        "/api/file/" + identifier
    )

    assert response.status_code == 422

    response = admin.delete(
        "/api/records/" + identifier
    )

    assert response.status_code == 422

    assert snapshot(api_client) == before
