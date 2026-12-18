
"""Concurrent HTTP contention on identical permission targets."""

import pytest

from test_real_http_permission_payload import (
    environment,
    payload,
    table,
    search_ids,
)

from test_authorized_http_concurrency import (
    concurrent_environment,
    prepare_writers,
    headers,
    run_parallel,
    assert_integrity,
)


def subject_column(origin):

    return (
        "user_id"
        if origin == "individual"
        else "department_id"
    )


def configure_journal(e, journal):

    actual = e.c.execute(
        "PRAGMA journal_mode=" + journal
    ).fetchone()[0]

    assert actual.upper() == journal


def grant_request(
    client,
    e,
    origin,
    token,
    subject,
    effect,
):

    body = payload(e, origin, effect)

    body["subject_id"] = subject

    response = client.post(
        "/api/permissions/grant",
        headers=headers(token),
        json=body,
    )

    return response.status_code, response.text


def assert_single_success(responses):

    successes = [
        index
        for index, (status, _) in enumerate(responses)
        if status == 200
    ]

    assert len(successes) == 1, responses

    for index, (status, body) in enumerate(responses):

        if index != successes[0]:

            assert status in (
                400, 403, 409, 503
            ), (status, body)

            lowered = body.casefold()

            for marker in (
                "traceback",
                "sqlite3.",
                "integrityerror",
                "operationalerror",
                "unique constraint failed",
                "database is locked",
            ):

                assert marker not in lowered

    return successes[0]


@pytest.mark.parametrize(
    "journal",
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
def test_same_target_concurrent_grants(
    concurrent_environment,
    journal,
    origin,
    workers,
    effect,
):

    e, app = concurrent_environment

    configure_journal(e, journal)

    actors, subjects, tokens = prepare_writers(
        e,
        workers,
        origin,
    )

    subject = subjects[0]

    def operation(client, index):

        return grant_request(
            client,
            e,
            origin,
            tokens[index],
            subject,
            effect,
        )

    responses = run_parallel(
        app,
        workers,
        operation,
    )

    winner = assert_single_success(responses)

    rows = e.c.execute(
        f"SELECT id,{subject_column(origin)},"
        f"granted_by,scope,target,effect "
        f"FROM {table(origin)}"
    ).fetchall()

    assert len(rows) == 1

    assert tuple(rows[0][1:]) == (
        subject,
        actors[winner],
        "record",
        "2",
        effect,
    )

    assert rows[0][0] > 0

    assert 2 not in search_ids(e)

    assert_integrity(e)


@pytest.mark.parametrize(
    "journal",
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
def test_same_permission_concurrent_revocations(
    concurrent_environment,
    journal,
    origin,
    workers,
):

    e, app = concurrent_environment

    configure_journal(e, journal)

    actors, subjects, tokens = prepare_writers(
        e,
        workers,
        origin,
    )

    from fastapi.testclient import TestClient

    with TestClient(
        app,
        base_url="http://127.0.0.1:8765",
    ) as client:

        status, body = grant_request(
            client,
            e,
            origin,
            tokens[0],
            subjects[0],
            "ALLOW",
        )

    assert status == 200, body

    rows = e.c.execute(
        f"SELECT id FROM {table(origin)}"
    ).fetchall()

    assert len(rows) == 1

    identity = rows[0][0]

    def operation(client, index):

        response = client.request(
            "DELETE",
            f"/api/permissions/{identity}",
            headers=headers(tokens[index]),
            json={
                "origin": origin,
                "reason": (
                    "Concurrent revocation "
                    + str(index)
                ),
            },
        )

        return response.status_code, response.text

    responses = run_parallel(
        app,
        workers,
        operation,
    )

    winner = assert_single_success(responses)

    revocations = (
        "individual_permission_revocations"
        if origin == "individual"
        else "department_permission_revocations"
    )

    rows = e.c.execute(
        f"SELECT permission_id,revoked_by,reason "
        f"FROM {revocations}"
    ).fetchall()

    assert len(rows) == 1

    assert tuple(rows[0]) == (
        identity,
        actors[winner],
        "Concurrent revocation " + str(winner),
    )

    assert e.c.execute(
        f"SELECT COUNT(*) FROM {table(origin)}"
    ).fetchone()[0] == 1

    assert_integrity(e)


@pytest.mark.parametrize(
    "journal",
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
def test_same_target_allow_deny_contention(
    concurrent_environment,
    journal,
    origin,
    workers,
):

    e, app = concurrent_environment

    configure_journal(e, journal)

    actors, subjects, tokens = prepare_writers(
        e,
        workers,
        origin,
    )

    def operation(client, index):

        effect = (
            "ALLOW"
            if index % 2 == 0
            else "DENY"
        )

        return grant_request(
            client,
            e,
            origin,
            tokens[index],
            subjects[0],
            effect,
        )

    responses = run_parallel(
        app,
        workers,
        operation,
    )

    winners = {
        index
        for index, (status, _) in enumerate(responses)
        if status == 200
    }

    assert len(winners) == 2, responses

    assert {
        index % 2
        for index in winners
    } == {0, 1}

    for index, (status, body) in enumerate(responses):

        if index not in winners:

            assert status in (
                400, 403, 409, 503
            ), (status, body)

            assert "traceback" not in body.casefold()
            assert "constraint failed" not in body.casefold()

    rows = e.c.execute(
        f"SELECT {subject_column(origin)},"
        f"granted_by,effect "
        f"FROM {table(origin)}"
    ).fetchall()

    assert len(rows) == 2

    assert {
        tuple(row)
        for row in rows
    } == {
        (
            subjects[0],
            actors[index],
            "ALLOW" if index % 2 == 0 else "DENY",
        )
        for index in winners
    }

    from backend.database.transactions import read_transaction

    from backend.permissions.batch_authorization_v9 import (
        authorize_records_v9,
    )

    if origin == "individual":

        subject_user = subjects[0]

    else:

        from backend.permissions.department_association import (
            assign_user_department,
        )

        try:

            e.c.execute("BEGIN IMMEDIATE")

            e.c.execute(
                "INSERT INTO users(name,role,digest) "
                "VALUES(?,?,?)",
                (
                    "contention_member",
                    "03",
                    "synthetic",
                ),
            )

            subject_user = e.c.execute(
                "SELECT user_id FROM users "
                "WHERE name=?",
                ("contention_member",),
            ).fetchone()[0]

            assign_user_department(
                e.c,
                actors[0],
                subject_user,
                subjects[0],
            )

            e.c.commit()

        except BaseException:

            e.c.rollback()
            raise

    with read_transaction(e.c):

        assert authorize_records_v9(
            e.c,
            subject_user,
            (2,),
        ) == (False,)

    assert_integrity(e)
