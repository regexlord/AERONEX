
"""Concurrent authorized HTTP mutations on independent connections."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from contextlib import contextmanager

import pytest

from fastapi import FastAPI, APIRouter, Request
from fastapi.testclient import TestClient

from backend.database.provider import sqlite3

from backend.authentication.csrf_protection import (
    SameOriginProtection,
)

from backend.permissions.http_permission_payload import (
    grant_permission_json,
    revoke_permission_json,
)

from test_real_http_permission_payload import (
    environment,
    payload,
    table,
    search_ids,
)

ORIGIN = "http://127.0.0.1:8765"


@pytest.fixture
def concurrent_environment(environment):

    e = environment

    db_path = e.c.execute(
        "PRAGMA database_list"
    ).fetchone()[2]

    assert db_path
    assert not e.c.in_transaction

    @contextmanager
    def connection():

        c = sqlite3.connect(
            db_path,
            timeout=30,
            check_same_thread=False,
        )

        try:
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA recursive_triggers=ON")
            c.execute("PRAGMA busy_timeout=30000")
            yield c

        finally:
            if c.in_transaction:
                c.rollback()
            c.close()

    app = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    router = APIRouter(prefix="/api")

    @router.post("/permissions/grant")
    async def grant(request: Request):

        with connection() as c:

            return await grant_permission_json(
                request,
                c,
                cookie_name="session",
            )

    @router.delete("/permissions/{permission_id}")
    async def revoke(
        request: Request,
        permission_id: int,
    ):

        with connection() as c:

            return await revoke_permission_json(
                request,
                c,
                cookie_name="session",
                permission_id=permission_id,
            )

    app.include_router(router)

    protected = SameOriginProtection(
        app,
        trusted_origin=ORIGIN,
    )

    yield e, protected


def prepare_writers(e, workers, origin):

    subjects = []
    actors = []

    try:
        e.c.execute("BEGIN IMMEDIATE")

        for index in range(workers):

            admin_name = f"writer_{index}"
            subject_name = f"subject_{index}"

            e.c.execute(
                "INSERT INTO users(name,role,digest) "
                "VALUES(?,?,?)",
                (admin_name, "01", "synthetic"),
            )

            admin_id = e.c.execute(
                "SELECT user_id FROM users WHERE name=?",
                (admin_name,),
            ).fetchone()[0]

            actors.append(admin_id)

            if origin == "individual":

                e.c.execute(
                    "INSERT INTO users(name,role,digest) "
                    "VALUES(?,?,?)",
                    (subject_name, "03", "synthetic"),
                )

                subject = e.c.execute(
                    "SELECT user_id FROM users WHERE name=?",
                    (subject_name,),
                ).fetchone()[0]

            else:

                from backend.permissions.department_repository import (
                    insert_department,
                )

                department = insert_department(
                    e.c,
                    admin_id,
                    f"Department {index}",
                )

                subject = department.department_id

            subjects.append(subject)

        e.c.commit()

    except BaseException:

        e.c.rollback()
        raise

    tokens = [
        e.manager.create(actor)
        for actor in actors
    ]

    assert len(set(tokens)) == workers
    assert len(set(actors)) == workers
    assert len(set(subjects)) == workers

    return actors, subjects, tokens


def headers(token):

    return {
        "Cookie": "session=" + token,
        "Origin": ORIGIN,
        "Sec-Fetch-Site": "same-origin",
    }


def run_parallel(app, workers, operation):

    barrier = Barrier(workers)

    def worker(index):

        with TestClient(
            app,
            base_url=ORIGIN,
        ) as client:

            barrier.wait(timeout=30)

            return operation(client, index)

    with ThreadPoolExecutor(
        max_workers=workers,
    ) as executor:

        return list(
            executor.map(worker, range(workers))
        )


def assert_integrity(e):

    assert not e.c.in_transaction

    assert e.c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert e.c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


def grant_parallel(
    e,
    app,
    origin,
    actors,
    subjects,
    tokens,
    effect,
):

    workers = len(tokens)

    def operation(client, index):

        body = payload(e, origin, effect)
        body["subject_id"] = subjects[index]

        response = client.post(
            "/api/permissions/grant",
            headers=headers(tokens[index]),
            json=body,
        )

        return response.status_code, response.text

    responses = run_parallel(
        app,
        workers,
        operation,
    )

    assert all(
        status == 200
        for status, _ in responses
    ), responses

    subject_column = (
        "user_id"
        if origin == "individual"
        else "department_id"
    )

    rows = e.c.execute(
        f"SELECT id,{subject_column},granted_by,"
        f"scope,target,effect FROM {table(origin)}"
    ).fetchall()

    assert len(rows) == workers

    assert {
        (row[1], row[2])
        for row in rows
    } == set(zip(subjects, actors))

    assert all(
        tuple(row[3:]) == ("record", "2", effect)
        for row in rows
    )

    assert len({
        row[0] for row in rows
    }) == workers

    assert_integrity(e)

    return {
        row[1]: row[0]
        for row in rows
    }


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"],
)
@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "workers",
    [4, 8],
)
@pytest.mark.parametrize(
    "effect",
    ["ALLOW", "DENY"],
)
def test_concurrent_authorized_grants(
    concurrent_environment,
    journal_mode,
    origin,
    workers,
    effect,
):

    e, app = concurrent_environment

    actual = e.c.execute(
        "PRAGMA journal_mode=" + journal_mode
    ).fetchone()[0]

    assert actual.upper() == journal_mode

    actors, subjects, tokens = prepare_writers(
        e, workers, origin
    )

    grant_parallel(
        e,
        app,
        origin,
        actors,
        subjects,
        tokens,
        effect,
    )

    assert 2 not in search_ids(e)


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"],
)
@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "workers",
    [4, 8],
)
def test_concurrent_authorized_revocations(
    concurrent_environment,
    journal_mode,
    origin,
    workers,
):

    e, app = concurrent_environment

    actual = e.c.execute(
        "PRAGMA journal_mode=" + journal_mode
    ).fetchone()[0]

    assert actual.upper() == journal_mode

    actors, subjects, tokens = prepare_writers(
        e, workers, origin
    )

    identities = grant_parallel(
        e,
        app,
        origin,
        actors,
        subjects,
        tokens,
        "ALLOW",
    )

    def operation(client, index):

        identity = identities[subjects[index]]

        response = client.request(
            "DELETE",
            f"/api/permissions/{identity}",
            headers=headers(tokens[index]),
            json={
                "origin": origin,
                "reason": "Concurrent authorized revocation",
            },
        )

        return response.status_code, response.text

    responses = run_parallel(
        app,
        workers,
        operation,
    )

    assert all(
        status == 200
        for status, _ in responses
    ), responses

    revocations = (
        "individual_permission_revocations"
        if origin == "individual"
        else "department_permission_revocations"
    )

    rows = e.c.execute(
        f"SELECT permission_id,revoked_by "
        f"FROM {revocations}"
    ).fetchall()

    assert len(rows) == workers

    assert {
        tuple(row) for row in rows
    } == {
        (identities[subject], actor)
        for subject, actor in zip(subjects, actors)
    }

    assert e.c.execute(
        f"SELECT COUNT(*) FROM {table(origin)}"
    ).fetchone()[0] == workers

    assert_integrity(e)


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "workers",
    [4, 8],
)
def test_mixed_authorized_and_revoked_sessions(
    concurrent_environment,
    origin,
    workers,
):

    e, app = concurrent_environment

    actors, subjects, tokens = prepare_writers(
        e, workers, origin
    )

    for index in range(1, workers, 2):

        e.manager.revoke(tokens[index])

    def operation(client, index):

        body = payload(e, origin)
        body["subject_id"] = subjects[index]

        response = client.post(
            "/api/permissions/grant",
            headers=headers(tokens[index]),
            json=body,
        )

        return response.status_code, response.text

    responses = run_parallel(
        app,
        workers,
        operation,
    )

    for index, (status, body) in enumerate(responses):

        expected = 200 if index % 2 == 0 else 401

        assert status == expected, body

    subject_column = (
        "user_id"
        if origin == "individual"
        else "department_id"
    )

    rows = e.c.execute(
        f"SELECT {subject_column},granted_by "
        f"FROM {table(origin)}"
    ).fetchall()

    assert len(rows) == workers // 2

    assert {
        tuple(row) for row in rows
    } == {
        (subjects[index], actors[index])
        for index in range(0, workers, 2)
    }

    assert_integrity(e)
