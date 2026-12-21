
import threading

from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor

import pytest

from backend.authentication import users as users_module
from backend.authentication.auth import sessions
from backend.database.db import db

pytestmark = pytest.mark.security


@pytest.fixture
def identities(api_client):

    with db(api_client["database"]) as connection:

        result = {}

        for name in [
            "testadmin",
            "testviewer",
            "testlimited"
        ]:

            row = connection.execute(
                "SELECT user_id FROM users WHERE name=?",
                (name,)
            ).fetchone()

            assert row is not None

            result[name] = row["user_id"]

    return result


def prepare_probe(connection):

    connection.execute(
        "CREATE TABLE IF NOT EXISTS "
        "coordination_probe (value TEXT)"
    )

    connection.commit()


def probe_count(connection):

    return connection.execute(
        "SELECT COUNT(*) FROM coordination_probe"
    ).fetchone()[0]


@pytest.mark.parametrize("count", [1, 3, 5])
def test_commit_revokes_target_sessions(
    api_client, identities, count
):

    user_id = identities["testviewer"]

    tokens = [
        sessions.create(user_id)
        for _ in range(count)
    ]

    other = sessions.create(
        identities["testlimited"]
    )

    with db(api_client["database"]) as connection:

        prepare_probe(connection)

        with users_module.coordinated_account_transaction(
            connection
        ) as (active, revoke):

            assert active.in_transaction

            active.execute(
                "INSERT INTO coordination_probe "
                "VALUES ('committed')"
            )

            revoke(user_id)

            assert all(
                sessions.resolve(token, touch=False)
                is not None
                for token in tokens
            )

        assert not connection.in_transaction

        assert probe_count(connection) == 1

    assert all(
        sessions.resolve(token, touch=False) is None
        for token in tokens
    )

    assert sessions.resolve(other) is not None


@pytest.mark.parametrize("count", [1, 3, 5])
def test_rollback_preserves_target_sessions(
    api_client, identities, count
):

    user_id = identities["testviewer"]

    tokens = [
        sessions.create(user_id)
        for _ in range(count)
    ]

    with db(api_client["database"]) as connection:

        prepare_probe(connection)

        with pytest.raises(
            RuntimeError,
            match="intentional rollback"
        ):

            with users_module.coordinated_account_transaction(
                connection
            ) as (active, revoke):

                active.execute(
                    "INSERT INTO coordination_probe "
                    "VALUES ('rollback')"
                )

                revoke(user_id)

                raise RuntimeError(
                    "intentional rollback"
                )

        assert not connection.in_transaction

        assert probe_count(connection) == 0

    assert all(
        sessions.resolve(token, touch=False)
        is not None
        for token in tokens
    )


def test_duplicate_revocation_is_deduplicated(
    api_client, identities, monkeypatch
):

    user_id = identities["testviewer"]

    token = sessions.create(user_id)

    original = users_module.revoke_sessions

    calls = []

    def tracked_revoke(identity):

        calls.append(identity)

        return original(identity)

    monkeypatch.setattr(
        users_module,
        "revoke_sessions",
        tracked_revoke
    )

    with db(api_client["database"]) as connection:

        with users_module.coordinated_account_transaction(
            connection
        ) as (active, revoke):

            revoke(user_id)
            revoke(user_id)
            revoke(user_id)

            assert calls == []

    assert calls == [user_id]

    assert sessions.resolve(token) is None


def test_multiple_identities_revoked(
    api_client, identities
):

    viewer = sessions.create(
        identities["testviewer"]
    )

    limited = sessions.create(
        identities["testlimited"]
    )

    admin = sessions.create(
        identities["testadmin"]
    )

    with db(api_client["database"]) as connection:

        with users_module.coordinated_account_transaction(
            connection
        ) as (active, revoke):

            revoke(identities["testviewer"])
            revoke(identities["testlimited"])

    assert sessions.resolve(viewer) is None
    assert sessions.resolve(limited) is None
    assert sessions.resolve(admin) is not None


def test_empty_revocation_preserves_sessions(
    api_client, identities
):

    token = sessions.create(
        identities["testviewer"]
    )

    with db(api_client["database"]) as connection:

        prepare_probe(connection)

        with users_module.coordinated_account_transaction(
            connection
        ) as (active, revoke):

            active.execute(
                "INSERT INTO coordination_probe "
                "VALUES ('profile-only')"
            )

        assert probe_count(connection) == 1

    assert sessions.resolve(token) is not None


@pytest.mark.parametrize(
    "invalid",
    [None, "", 123, True, []]
)
def test_invalid_revocation_rolls_back(
    api_client, identities, invalid
):

    token = sessions.create(
        identities["testviewer"]
    )

    with db(api_client["database"]) as connection:

        prepare_probe(connection)

        with pytest.raises(ValueError):

            with users_module.coordinated_account_transaction(
                connection
            ) as (active, revoke):

                active.execute(
                    "INSERT INTO coordination_probe "
                    "VALUES ('invalid')"
                )

                revoke(invalid)

        assert probe_count(connection) == 0

    assert sessions.resolve(token) is not None


def test_revocation_observes_committed_database(
    api_client, identities, monkeypatch
):

    user_id = identities["testviewer"]

    token = sessions.create(user_id)

    original = users_module.revoke_sessions

    observations = []

    def inspect_commit(identity):

        with db(api_client["database"]) as reader:

            observations.append(
                probe_count(reader)
            )

        return original(identity)

    monkeypatch.setattr(
        users_module,
        "revoke_sessions",
        inspect_commit
    )

    with db(api_client["database"]) as connection:

        prepare_probe(connection)

        with users_module.coordinated_account_transaction(
            connection
        ) as (active, revoke):

            active.execute(
                "INSERT INTO coordination_probe "
                "VALUES ('commit-visible')"
            )

            revoke(user_id)

    assert observations == [1]
    assert sessions.resolve(token) is None


def test_commit_failure_preserves_sessions(
    api_client, identities, monkeypatch
):

    user_id = identities["testviewer"]

    token = sessions.create(user_id)

    original = users_module.write_transaction

    @contextmanager
    def failing_transaction(connection):

        with original(connection) as active:

            yield active

            raise RuntimeError(
                "simulated pre-commit failure"
            )

    monkeypatch.setattr(
        users_module,
        "write_transaction",
        failing_transaction
    )

    with db(api_client["database"]) as connection:

        prepare_probe(connection)

        with pytest.raises(
            RuntimeError,
            match="simulated pre-commit failure"
        ):

            with users_module.coordinated_account_transaction(
                connection
            ) as (active, revoke):

                active.execute(
                    "INSERT INTO coordination_probe "
                    "VALUES ('failed-commit')"
                )

                revoke(user_id)

        assert probe_count(connection) == 0

    assert sessions.resolve(token) is not None


def test_resolve_waits_for_commit_revocation(
    api_client, identities, monkeypatch
):

    user_id = identities["testviewer"]

    token = sessions.create(user_id)

    committed = threading.Event()
    reader_started = threading.Event()
    reader_finished = threading.Event()
    allow_revocation = threading.Event()

    original = users_module.revoke_sessions

    def delayed_revoke(identity):

        committed.set()

        if not allow_revocation.wait(10):
            raise RuntimeError("Revocation test timed out")

        return original(identity)

    monkeypatch.setattr(
        users_module,
        "revoke_sessions",
        delayed_revoke
    )

    def writer():

        with db(api_client["database"]) as connection:

            with users_module.coordinated_account_transaction(
                connection
            ) as (active, revoke):

                revoke(user_id)

    def reader():

        reader_started.set()

        try:

            return sessions.resolve(
                token, touch=False
            )

        finally:

            reader_finished.set()

    with ThreadPoolExecutor(max_workers=2) as pool:

        write_future = pool.submit(writer)

        try:

            assert committed.wait(5)

            read_future = pool.submit(reader)

            assert reader_started.wait(5)

            assert not reader_finished.wait(0.2)

        finally:

            allow_revocation.set()

        write_future.result(timeout=10)

        assert read_future.result(timeout=10) is None

    assert reader_finished.is_set()


@pytest.mark.parametrize("rollback", [False, True])
def test_session_lock_released_after_transaction(
    api_client, identities, rollback
):

    user_id = identities["testviewer"]

    token = sessions.create(user_id)

    def writer():

        with db(api_client["database"]) as connection:

            try:

                with users_module.coordinated_account_transaction(
                    connection
                ) as (active, revoke):

                    revoke(user_id)

                    if rollback:

                        raise RuntimeError(
                            "intentional rollback"
                        )

            except RuntimeError as error:

                assert rollback

                assert str(error) == (
                    "intentional rollback"
                )

    with ThreadPoolExecutor(max_workers=2) as pool:

        pool.submit(writer).result(timeout=10)

        result = pool.submit(
            sessions.resolve,
            token
        ).result(timeout=5)

    assert (result is not None) == rollback
