
import ast
import threading

from pathlib import Path
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor

import pytest

from fastapi.testclient import TestClient

from backend.authentication import users as users_module
from backend.authentication.auth import sessions
from backend.database.db import db

import main

pytestmark = pytest.mark.security


def test_read_guard_encloses_transaction():

    source = Path(
        users_module.__file__
    ).read_text(encoding="utf-8-sig")

    tree = ast.parse(source)

    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "users"
    )

    guards = [
        node for node in ast.walk(function)
        if isinstance(node, ast.With)
        and any(
            ast.unparse(item.context_expr)
            == "sessions.coordination()"
            for item in node.items
        )
    ]

    assert len(guards) == 1

    guard = guards[0]

    assert any(
        isinstance(node, ast.With)
        and any(
            ast.unparse(item.context_expr)
            == "read_transaction(connection)"
            for item in node.items
        )
        for node in ast.walk(guard)
    )

    assert not any(
        isinstance(node, ast.Call)
        and ast.unparse(node.func)
        == "write_transaction"
        for node in ast.walk(guard)
    )


@pytest.mark.parametrize(
    "journal_mode",
    ["DELETE", "WAL"]
)
def test_reader_and_credential_writer(
    api_client,
    monkeypatch,
    journal_mode
):

    database = api_client["database"]

    with db(database) as connection:

        actual = connection.execute(
            "PRAGMA journal_mode=" + journal_mode
        ).fetchone()[0]

        assert actual.upper() == journal_mode

    client = api_client["client"]

    response = client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": api_client["password"]
        }
    )

    assert response.status_code == 200

    token = response.cookies["session"]

    reader_has_snapshot = threading.Event()
    writer_has_transaction = threading.Event()
    resume_reader = threading.Event()

    original_read = users_module.read_transaction
    original_write = users_module.write_transaction

    @contextmanager
    def controlled_read(connection):

        with original_read(connection) as active:

            active.execute(
                "SELECT COUNT(*) FROM users"
            ).fetchone()

            reader_has_snapshot.set()

            if not resume_reader.wait(10):

                raise RuntimeError(
                    "Reader synchronization timeout"
                )

            yield active

    @contextmanager
    def controlled_write(connection):

        with original_write(connection) as active:

            writer_has_transaction.set()

            yield active

    monkeypatch.setattr(
        users_module,
        "read_transaction",
        controlled_read
    )

    monkeypatch.setattr(
        users_module,
        "write_transaction",
        controlled_write
    )

    def reader():

        with TestClient(main.app) as other:

            other.cookies.set(
                "session", token
            )

            return other.get(
                "/api/users"
            ).status_code

    def writer():

        with TestClient(main.app) as other:

            other.cookies.set(
                "session", token
            )

            return other.post(
                "/api/users/reset-password",
                json={
                    "name": "testviewer",
                    "password": "SyntheticNewPassword456!"
                }
            ).status_code

    with ThreadPoolExecutor(
        max_workers=2
    ) as executor:

        read_future = executor.submit(reader)

        try:

            assert reader_has_snapshot.wait(5)

            write_future = executor.submit(writer)

            # The writer may initially wait in auth()
            # for the reader's session guard.
            # Release the reader without requiring the
            # writer to acquire that same guard first.

            resume_reader.set()

            assert read_future.result(
                timeout=20
            ) == 200

            assert writer_has_transaction.wait(10)

            assert write_future.result(
                timeout=20
            ) == 200

        finally:

            resume_reader.set()

    assert sessions.resolve(
        token, touch=False
    ) is not None

    with db(database) as connection:

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert not connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()
