
import threading

from concurrent.futures import ThreadPoolExecutor

import pytest

from fastapi.testclient import TestClient

from backend.database.db import db
from backend.authentication.auth import sessions

import main

pytestmark = pytest.mark.security

DEACTIVATE_METHOD = 'POST'
DEACTIVATE_PATH = '/api/users/deactivate'

PASSWORD = "SyntheticPassword123!"


def login(client, name, password):

    response = client.post(
        "/api/login",
        json={
            "name": name,
            "password": password
        }
    )

    assert response.status_code == 200, response.text

    return response.cookies["session"]


def payload(name, role="02"):

    return {
        "name": name,
        "password": PASSWORD,
        "role": role,
        "full_name": "Concurrency Test",
        "department": "Test"
    }


def parallel_requests(actions):

    barrier = threading.Barrier(len(actions))

    def invoke(action):

        barrier.wait(timeout=10)

        return action()

    with ThreadPoolExecutor(
        max_workers=len(actions)
    ) as executor:

        futures = [
            executor.submit(invoke, action)
            for action in actions
        ]

        return [
            future.result(timeout=45)
            for future in futures
        ]


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"]
)
@pytest.mark.parametrize(
    "workers",
    [2, 4]
)
def test_concurrent_duplicate_account_creation(
    api_client, journal_mode, workers
):

    database = api_client["database"]

    with db(database) as connection:

        mode = connection.execute(
            "PRAGMA journal_mode=" + journal_mode
        ).fetchone()[0]

        assert mode.upper() == journal_mode

    token = login(
        api_client["client"],
        "testadmin",
        api_client["password"]
    )

    account = "parallel_duplicate"

    def create():

        with TestClient(main.app) as client:

            client.cookies.set("session", token)

            return client.post(
                "/api/users",
                json=payload(account)
            ).status_code

    results = parallel_requests(
        [create] * workers
    )

    assert sorted(results) == (
        [200] + [409] * (workers - 1)
    )

    with db(database) as connection:

        rows = connection.execute(
            "SELECT user_id, role FROM users "
            "WHERE name=?",
            (account,)
        ).fetchall()

        assert len(rows) == 1

        assert rows[0]["role"] == "02"

        assert rows[0]["user_id"]

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert not connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"]
)
def test_concurrent_distinct_account_creation(
    api_client, journal_mode
):

    database = api_client["database"]

    with db(database) as connection:

        mode = connection.execute(
            "PRAGMA journal_mode=" + journal_mode
        ).fetchone()[0]

        assert mode.upper() == journal_mode

    token = login(
        api_client["client"],
        "testadmin",
        api_client["password"]
    )

    names = [
        "parallel_user_01",
        "parallel_user_02",
        "parallel_user_03",
        "parallel_user_04"
    ]

    def create(name):

        with TestClient(main.app) as client:

            client.cookies.set("session", token)

            return client.post(
                "/api/users",
                json=payload(name)
            ).status_code

    results = parallel_requests([
        lambda name=name: create(name)
        for name in names
    ])

    assert results == [200] * len(names)

    with db(database) as connection:

        rows = connection.execute(
            "SELECT user_id, name FROM users "
            "WHERE name IN (?, ?, ?, ?)",
            tuple(names)
        ).fetchall()

        assert len(rows) == len(names)

        assert {
            row["name"] for row in rows
        } == set(names)

        assert len({
            row["user_id"] for row in rows
        }) == len(names)


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"]
)
@pytest.mark.parametrize(
    "iteration",
    range(3)
)
def test_mutual_administrator_deactivation(
    api_client, journal_mode, iteration
):

    database = api_client["database"]

    with db(database) as connection:

        mode = connection.execute(
            "PRAGMA journal_mode=" + journal_mode
        ).fetchone()[0]

        assert mode.upper() == journal_mode

    original_client = api_client["client"]

    first_token = login(
        original_client,
        "testadmin",
        api_client["password"]
    )

    second_name = "parallel_admin"

    response = original_client.post(
        "/api/users",
        json=payload(second_name, "01")
    )

    assert response.status_code == 200, response.text

    with TestClient(main.app) as second_client:

        second_token = login(
            second_client,
            second_name,
            PASSWORD
        )

    with db(database) as connection:

        before = connection.execute(
            "SELECT COUNT(*) FROM users "
            "WHERE role='01' "
            "AND digest!='!disabled'"
        ).fetchone()[0]

        assert before == 2

    def deactivate(token, name):

        with TestClient(main.app) as client:

            client.cookies.set("session", token)

            return client.request(
                DEACTIVATE_METHOD,
                DEACTIVATE_PATH,
                json={"name": name}
            ).status_code

    results = parallel_requests([
        lambda: deactivate(
            first_token,
            second_name
        ),
        lambda: deactivate(
            second_token,
            "testadmin"
        )
    ])

    assert results.count(200) == 1, results

    assert all(
        status in {200, 401, 403}
        for status in results
    ), results

    with db(database) as connection:

        rows = connection.execute(
            "SELECT name, digest FROM users "
            "WHERE role='01' "
            "AND name IN (?, ?)",
            ("testadmin", second_name)
        ).fetchall()

        assert len(rows) == 2

        active = [
            row["name"]
            for row in rows
            if row["digest"] != "!disabled"
        ]

        assert len(active) == 1

        assert connection.execute(
            "SELECT COUNT(*) FROM users "
            "WHERE role='01' "
            "AND digest!='!disabled'"
        ).fetchone()[0] == 1

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert not connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    tokens = {
        "testadmin": first_token,
        second_name: second_token
    }

    for name, token in tokens.items():

        if name in active:

            assert sessions.resolve(
                token, touch=False
            ) is not None

        else:

            assert sessions.resolve(
                token, touch=False
            ) is None
