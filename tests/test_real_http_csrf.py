
"""Real candidate database CSRF integration tests."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.authentication.csrf_protection import (
    SameOriginProtection,
)

from test_real_http_permission_payload import (
    environment,
    headers,
    payload,
    permission_id,
    snapshot,
    search_ids,
    table,
)


ORIGIN = "http://testserver:8765"

TRUSTED_ORIGIN = "http://127.0.0.1:8765"

ORIGINS = [
    None,
    "null",
    "https://evil.example",
    "http://localhost:8765",
    "http://127.0.0.1:8766",
    TRUSTED_ORIGIN + "/",
    TRUSTED_ORIGIN + ",https://evil.example",
]


@pytest.fixture
def protected(environment):

    e = environment

    app = SameOriginProtection(
        e.client.app,
        trusted_origin=TRUSTED_ORIGIN,
    )

    with TestClient(
        app,
        base_url=TRUSTED_ORIGIN,
    ) as client:

        yield e, client


def request_headers(
    e,
    actor="admin",
    origin=TRUSTED_ORIGIN,
    extra=None,
):

    result = headers(e, actor)

    if origin is not None:
        result["Origin"] = origin

    if extra:
        result.update(extra)

    return result


def grant_request(
    e,
    client,
    origin,
    effect="ALLOW",
    actor="admin",
    request_origin=TRUSTED_ORIGIN,
    extra=None,
):

    return client.post(
        "/api/permissions/grant",
        headers=request_headers(
            e,
            actor,
            request_origin,
            extra,
        ),
        json=payload(e, origin, effect),
    )


def revoke_request(
    e,
    client,
    origin,
    identity,
    actor="admin",
    request_origin=TRUSTED_ORIGIN,
    extra=None,
):

    return client.request(
        "DELETE",
        "/api/permissions/" + str(identity),
        headers=request_headers(
            e,
            actor,
            request_origin,
            extra,
        ),
        json={
            "origin": origin,
            "reason": "CSRF integration revocation",
        },
    )


def assert_csrf_rejected(response):

    assert response.status_code == 403

    assert response.json() == {
        "detail": "Request origin rejected",
    }

    assert response.headers["cache-control"] == (
        "no-store"
    )

    assert response.headers[
        "x-content-type-options"
    ] == "nosniff"


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "request_origin",
    ORIGINS,
)
def test_rejected_grant_database_nonmutation(
    protected,
    origin,
    request_origin,
):

    e, client = protected

    before = snapshot(e)

    response = grant_request(
        e,
        client,
        origin,
        request_origin=request_origin,
    )

    assert_csrf_rejected(response)

    assert snapshot(e) == before
    assert 2 not in search_ids(e)


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "request_origin",
    ORIGINS,
)
def test_rejected_revocation_database_nonmutation(
    protected,
    origin,
    request_origin,
):

    e, client = protected

    response = grant_request(
        e,
        client,
        origin,
    )

    assert response.status_code in (200, 201)

    identity = permission_id(e, origin)

    before = snapshot(e)

    response = revoke_request(
        e,
        client,
        origin,
        identity,
        request_origin=request_origin,
    )

    assert_csrf_rejected(response)

    assert snapshot(e) == before
    assert 2 in search_ids(e)


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
def test_same_origin_grant_revocation(
    protected,
    origin,
):

    e, client = protected

    assert 2 not in search_ids(e)

    response = grant_request(
        e,
        client,
        origin,
        extra={
            "Sec-Fetch-Site": "same-origin",
        },
    )

    assert response.status_code in (200, 201)

    assert 2 in search_ids(e)

    identity = permission_id(e, origin)

    response = revoke_request(
        e,
        client,
        origin,
        identity,
    )

    assert response.status_code in (200, 204)

    assert 2 not in search_ids(e)


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "actor",
    ["viewer", "limited"],
)
def test_same_origin_does_not_grant_privilege(
    protected,
    origin,
    actor,
):

    e, client = protected

    before = snapshot(e)

    response = grant_request(
        e,
        client,
        origin,
        actor=actor,
    )

    assert response.status_code == 403

    assert snapshot(e) == before


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "fetch_site",
    ["cross-site", "same-site", "none"],
)
def test_fetch_metadata_database_nonmutation(
    protected,
    origin,
    fetch_site,
):

    e, client = protected

    before = snapshot(e)

    response = grant_request(
        e,
        client,
        origin,
        extra={
            "Sec-Fetch-Site": fetch_site,
        },
    )

    assert_csrf_rejected(response)

    assert snapshot(e) == before


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
def test_duplicate_origin_database_nonmutation(
    protected,
    origin,
):

    e, client = protected

    before = snapshot(e)

    request_headers_list = list(
        headers(e).items()
    )

    request_headers_list.extend([
        ("Origin", TRUSTED_ORIGIN),
        ("Origin", TRUSTED_ORIGIN),
    ])

    response = client.post(
        "/api/permissions/grant",
        headers=request_headers_list,
        json=payload(e, origin),
    )

    assert_csrf_rejected(response)

    assert snapshot(e) == before


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "extra",
    [
        {"Host": "evil.example"},
        {"X-Forwarded-Host": "evil.example"},
        {"Forwarded": "host=evil.example;proto=https"},
    ],
)
def test_forwarded_headers_cannot_override_origin(
    protected,
    origin,
    extra,
):

    e, client = protected

    before = snapshot(e)

    response = grant_request(
        e,
        client,
        origin,
        request_origin="https://evil.example",
        extra=extra,
    )

    assert_csrf_rejected(response)

    assert snapshot(e) == before


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "workers",
    [4, 8],
)
def test_parallel_rejected_grants(
    protected,
    origin,
    workers,
):

    e, client = protected

    before = snapshot(e)

    barrier = Barrier(workers)

    def worker(index):

        barrier.wait(timeout=20)

        return grant_request(
            e,
            client,
            origin,
            request_origin=(
                "https://evil" + str(index) + ".example"
            ),
        )

    with ThreadPoolExecutor(
        max_workers=workers,
    ) as executor:

        responses = list(
            executor.map(
                worker,
                range(workers),
            )
        )

    assert len(responses) == workers

    for response in responses:

        assert_csrf_rejected(response)

    assert snapshot(e) == before
    assert 2 not in search_ids(e)


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "workers",
    [4, 8],
)
def test_parallel_rejected_revocations(
    protected,
    origin,
    workers,
):

    e, client = protected

    response = grant_request(
        e,
        client,
        origin,
    )

    assert response.status_code in (200, 201)

    identity = permission_id(e, origin)

    before = snapshot(e)

    barrier = Barrier(workers)

    def worker(index):

        barrier.wait(timeout=20)

        return revoke_request(
            e,
            client,
            origin,
            identity,
            request_origin=(
                "https://evil" + str(index) + ".example"
            ),
        )

    with ThreadPoolExecutor(
        max_workers=workers,
    ) as executor:

        responses = list(
            executor.map(
                worker,
                range(workers),
            )
        )

    for response in responses:

        assert_csrf_rejected(response)

    assert snapshot(e) == before
    assert 2 in search_ids(e)


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "workers",
    [4, 8],
)
def test_parallel_mixed_origin_grants(
    protected,
    origin,
    workers,
):

    e, client = protected

    barrier = Barrier(workers)

    def worker(index):

        barrier.wait(timeout=20)

        request_origin = (
            TRUSTED_ORIGIN
            if index == 0
            else "https://evil.example"
        )

        return grant_request(
            e,
            client,
            origin,
            request_origin=request_origin,
        )

    with ThreadPoolExecutor(
        max_workers=workers,
    ) as executor:

        responses = list(
            executor.map(
                worker,
                range(workers),
            )
        )

    assert responses[0].status_code in (200, 201)

    for response in responses[1:]:

        assert_csrf_rejected(response)

    rows = e.c.execute(
        "SELECT id FROM " + table(origin)
    ).fetchall()

    assert len(rows) == 1

    assert 2 in search_ids(e)


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
def test_parallel_mixed_origin_revocations(
    protected,
    origin,
):

    e, client = protected

    response = grant_request(
        e,
        client,
        origin,
    )

    assert response.status_code in (200, 201)

    identity = permission_id(e, origin)

    workers = 8
    barrier = Barrier(workers)

    def worker(index):

        barrier.wait(timeout=20)

        return revoke_request(
            e,
            client,
            origin,
            identity,
            request_origin=(
                TRUSTED_ORIGIN
                if index == 0
                else "https://evil.example"
            ),
        )

    with ThreadPoolExecutor(
        max_workers=workers,
    ) as executor:

        responses = list(
            executor.map(
                worker,
                range(workers),
            )
        )

    assert responses[0].status_code in (200, 204)

    for response in responses[1:]:

        assert_csrf_rejected(response)

    revocations = (
        "individual_permission_revocations"
        if origin == "individual"
        else "department_permission_revocations"
    )

    rows = e.c.execute(
        "SELECT permission_id FROM " + revocations
    ).fetchall()

    assert len(rows) == 1
    assert rows[0][0] == identity

    assert 2 not in search_ids(e)


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
def test_database_integrity_after_csrf_rejection(
    protected,
    origin,
):

    e, client = protected

    before = snapshot(e)

    response = grant_request(
        e,
        client,
        origin,
        request_origin=None,
    )

    assert_csrf_rejected(response)

    assert snapshot(e) == before

    assert e.c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert e.c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
