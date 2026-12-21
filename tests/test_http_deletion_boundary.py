
"""Real deletion CSRF and HTTP error redaction regression."""

import pytest

from fastapi import HTTPException
from fastapi.testclient import TestClient

from backend.authentication.http_boundary import HttpBoundary

from backend.documents import audited_deletion as deletion

from backend.database.transactions import read_transaction

from backend.permissions.record_identity import record_identity_state

from test_real_http_file_deletion import (
    environment,
    cookie,
    snapshot,
    permission_history,
    grant,
    get_file,
    assert_file_success,
)


ORIGIN = "http://127.0.0.1:8765"
HOST = "127.0.0.1:8765"

PRIVATE_MARKER = "SYNTHETIC_PRIVATE_DATABASE_INFORMATION"


@pytest.fixture
def protected(environment):

    e = environment

    app = HttpBoundary(
        e.client.app,
        trusted_origin=ORIGIN,
    )

    with TestClient(
        app,
        base_url=ORIGIN,
    ) as client:

        yield e, client


def delete_request(
    e,
    client,
    *,
    actor="admin",
    record_id=None,
    extra=None,
):

    if record_id is None:

        record_id = e.record_id

    headers = cookie(e, actor)

    headers["Origin"] = ORIGIN

    if extra:

        for key, value in extra.items():

            if value is None:

                headers.pop(key, None)

            else:

                headers[key] = value

    return client.delete(
        f"/api/records/{record_id}",
        headers=headers,
    )


def assert_integrity(e):

    assert not e.c.in_transaction

    assert e.c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert e.c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize(
    "extra",
    [
        {"Origin": None},
        {"Origin": "null"},
        {"Origin": "https://evil.example"},
        {"Origin": "http://localhost:8765"},
        {"Origin": ORIGIN + "/"},
        {"Origin": ORIGIN + ",https://evil.example"},
        {"Host": "evil.example"},
        {"Host": "127.0.0.1:8766"},
        {"Host": "localhost:8765"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
        {"Sec-Fetch-Site": "none"},
        {
            "Host": "evil.example",
            "X-Forwarded-Host": HOST,
        },
        {
            "Origin": "https://evil.example",
            "Forwarded": "host=" + HOST,
        },
    ],
)
@pytest.mark.parametrize(
    "target",
    ["document", "empty_topic"],
)
def test_rejected_deletion_nonmutation(
    protected,
    extra,
    target,
):

    e, client = protected

    record_id = (
        e.record_id
        if target == "document"
        else e.empty_topic
    )

    grant(e, "individual")

    before = snapshot(e)
    original_file = e.physical.read_bytes()

    response = delete_request(
        e,
        client,
        record_id=record_id,
        extra=extra,
    )

    assert response.status_code == 403

    assert response.json()["detail"] in (
        "Request origin rejected",
        "Request boundary rejected",
    )

    assert response.headers["cache-control"] == "no-store"

    assert snapshot(e) == before

    assert e.physical.read_bytes() == original_file

    assert_file_success(
        get_file(e, "limited"),
        "download",
    )

    with read_transaction(e.c):

        assert record_identity_state(
            e.c,
            record_id,
        ) == "ACTIVE"

    assert_integrity(e)


@pytest.mark.parametrize(
    "duplicate",
    ["Host", "Origin"],
)
def test_duplicate_header_nonmutation(
    protected,
    duplicate,
):

    e, client = protected

    before = snapshot(e)

    headers = list(cookie(e, "admin").items())

    headers.extend([
        ("Host", HOST),
        ("Origin", ORIGIN),
    ])

    headers.append((
        duplicate,
        HOST if duplicate == "Host" else ORIGIN,
    ))

    response = client.delete(
        f"/api/records/{e.record_id}",
        headers=headers,
    )

    assert response.status_code == 403
    assert snapshot(e) == before
    assert_integrity(e)


@pytest.mark.parametrize(
    "actor",
    ["viewer", "limited"],
)
def test_same_origin_does_not_grant_delete(
    protected,
    actor,
):

    e, client = protected

    before = snapshot(e)

    response = delete_request(
        e,
        client,
        actor=actor,
    )

    assert response.status_code == 403
    assert snapshot(e) == before

    assert_integrity(e)


@pytest.mark.parametrize(
    "target",
    ["document", "empty_topic"],
)
def test_authorized_same_origin_deletion(
    protected,
    target,
):

    e, client = protected

    grant(e, "individual")
    grant(e, "department")

    history = permission_history(e)
    original_file = e.physical.read_bytes()

    record_id = (
        e.record_id
        if target == "document"
        else e.empty_topic
    )

    response = delete_request(
        e,
        client,
        record_id=record_id,
        extra={
            "Sec-Fetch-Site": "same-origin",
        },
    )

    assert response.status_code == 200

    assert response.json()["deleted"] is True

    assert permission_history(e) == history

    assert e.physical.read_bytes() == original_file

    with read_transaction(e.c):

        assert record_identity_state(
            e.c,
            record_id,
        ) == "RETIRED"

    assert_integrity(e)


def test_dependent_topic_error_redaction(
    protected,
):

    e, client = protected

    before = snapshot(e)

    response = delete_request(
        e,
        client,
        record_id=e.root_id,
    )

    assert response.status_code == 409

    assert response.json() == {
        "detail": "Topic contains dependent records",
    }

    assert snapshot(e) == before


def test_retired_record_error_redaction(
    protected,
):

    e, client = protected

    assert delete_request(
        e, client
    ).status_code == 200

    before = snapshot(e)

    response = delete_request(e, client)

    assert response.status_code == 404

    assert response.json() == {
        "detail": "Record not found",
    }

    assert snapshot(e) == before


@pytest.mark.parametrize(
    "status,expected_status,expected_detail",
    [
        (401, 401, "Authentication required"),
        (403, 403, "Access denied"),
        (404, 404, "Record not found"),
        (409, 409, "Topic contains dependent records"),
        (400, 503, "Operation unavailable"),
        (422, 503, "Operation unavailable"),
        (500, 503, "Operation unavailable"),
        (503, 503, "Operation unavailable"),
    ],
)
def test_exception_detail_and_header_redaction(
    protected,
    monkeypatch,
    status,
    expected_status,
    expected_detail,
):

    e, client = protected

    before = snapshot(e)
    original_file = e.physical.read_bytes()

    def fail_audit(*args, **kwargs):

        raise HTTPException(
            status_code=status,
            detail=PRIVATE_MARKER,
            headers={
                "X-Private-Database": PRIVATE_MARKER,
                "Set-Cookie": "private=" + PRIVATE_MARKER,
            },
        )

    monkeypatch.setattr(
        deletion,
        "log_event",
        fail_audit,
    )

    response = delete_request(e, client)

    assert response.status_code == expected_status

    assert response.json() == {
        "detail": expected_detail,
    }

    assert PRIVATE_MARKER not in response.text

    assert PRIVATE_MARKER not in str(response.headers)

    assert "x-private-database" not in response.headers

    assert "set-cookie" not in response.headers

    assert snapshot(e) == before

    assert e.physical.read_bytes() == original_file

    with read_transaction(e.c):

        assert record_identity_state(
            e.c,
            e.record_id,
        ) == "ACTIVE"

    assert_integrity(e)


def test_unexpected_exception_redaction(
    protected,
    monkeypatch,
):

    e, client = protected

    before = snapshot(e)

    def fail_audit(*args, **kwargs):

        raise RuntimeError(PRIVATE_MARKER)

    monkeypatch.setattr(
        deletion,
        "log_event",
        fail_audit,
    )

    response = delete_request(e, client)

    assert response.status_code == 503

    assert response.json() == {
        "detail": "Operation unavailable",
    }

    assert PRIVATE_MARKER not in response.text

    assert snapshot(e) == before

    assert_integrity(e)
