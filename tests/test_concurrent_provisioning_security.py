
import os
import subprocess
import sys
import threading

from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from backend.authentication import provisioning as engine
from backend.authentication.passwords import digest
from backend.database.db import db
from backend.database.provider import sqlite3

pytestmark = pytest.mark.security

PASSWORD_A = "SyntheticProvisioningAlpha123!"
PASSWORD_B = "SyntheticProvisioningBeta456!"

ROOT = Path(__file__).resolve().parent.parent


def prepare_database(
    isolated_connection,
    tmp_path,
    journal_mode
):

    database = tmp_path / "provisioning.db"

    with closing(sqlite3.connect(database)) as copy:

        isolated_connection.backup(copy)

    with db(database) as connection:

        actual = connection.execute(
            "PRAGMA journal_mode=" + journal_mode
        ).fetchone()[0]

        assert actual.upper() == journal_mode

        connection.execute("DELETE FROM users")
        connection.execute("DELETE FROM records")
        connection.execute("DELETE FROM settings")

        connection.commit()

    return database


def verify_installation(database):

    with db(database) as connection:

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert not connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        counts = dict(
            connection.execute(
                "SELECT role,COUNT(*) FROM users "
                "GROUP BY role"
            ).fetchall()
        )

        assert counts == {
            "01": 20,
            "02": 500,
            "03": 200
        }

        assert connection.execute(
            "SELECT COUNT(DISTINCT user_id) FROM users"
        ).fetchone()[0] == 720

        assert connection.execute(
            "SELECT COUNT(*) FROM users "
            "WHERE digest!='!disabled'"
        ).fetchone()[0] == 1

        assert connection.execute(
            "SELECT COUNT(*) FROM records"
        ).fetchone()[0] == 7

        assert engine.read_marker(
            connection, "provisioned"
        )

        assert engine.read_marker(
            connection, "tree_demo_v012"
        )

        row = connection.execute(
            "SELECT user_id,salt,digest,role "
            "FROM users WHERE name='admin001'"
        ).fetchone()

        assert row["role"] == "01"

        return dict(row)


@pytest.mark.parametrize(
    "journal_mode", ["DELETE", "WAL"]
)
@pytest.mark.parametrize(
    "workers", [2, 4]
)
def test_concurrent_provisioning(
    isolated_connection,
    tmp_path,
    journal_mode,
    workers
):

    database = prepare_database(
        isolated_connection,
        tmp_path,
        journal_mode
    )

    barrier = threading.Barrier(workers)

    passwords = [
        PASSWORD_A + str(index)
        for index in range(workers)
    ]

    def install(password):

        with db(database) as connection:

            barrier.wait(timeout=15)

            result = engine.provision_installation(
                connection, password
            )

            return result, password

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        futures = [
            executor.submit(install, password)
            for password in passwords
        ]

        results = [
            future.result(timeout=45)
            for future in futures
        ]

    winners = [
        password
        for result, password in results
        if result == "provisioned"
    ]

    assert len(winners) == 1

    assert sum(
        result == "already_provisioned"
        for result, _ in results
    ) == workers - 1

    admin = verify_installation(database)

    assert admin["digest"] == digest(
        winners[0], admin["salt"]
    )

    for password in passwords:

        if password != winners[0]:

            assert admin["digest"] != digest(
                password, admin["salt"]
            )


def startup_environment(root, password=None):

    root = root.resolve()

    root.mkdir(parents=True, exist_ok=True)

    environment = os.environ.copy()

    environment["LOCALAPPDATA"] = str(root)

    environment.pop(
        "AERONEX_ADMIN_PASSWORD", None
    )

    if password is not None:

        environment[
            "AERONEX_ADMIN_PASSWORD"
        ] = password

    environment["PYTHONUTF8"] = "1"
    environment["PYTHONIOENCODING"] = "utf-8"

    return environment


STARTUP_CODE = """
import os
from pathlib import Path
from unittest.mock import patch

root = Path(os.environ["LOCALAPPDATA"]).resolve()

with patch.object(Path, "home", return_value=root):

    import main

    from backend.config import DATA

    assert DATA.resolve() == (
        root / "Aeronex-v010"
    ).resolve()

    assert main.app is not None

print("STARTUP_OK")
"""


def run_startup(root, password=None):

    return subprocess.run(
        [
            sys.executable,
            "-c",
            STARTUP_CODE
        ],
        cwd=ROOT,
        env=startup_environment(root, password),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90
    )


@pytest.mark.parametrize(
    "password",
    [None, "", "short", "x" * 14, "x" * 129]
)
def test_real_startup_rejects_invalid_password(
    tmp_path, password
):

    root = tmp_path / "startup"

    result = run_startup(root, password)

    assert result.returncode != 0

    assert "STARTUP_OK" not in result.stdout

    assert "ProvisioningError" in result.stderr

    database = root / "Aeronex-v010" / "data.db"

    assert database.is_file()

    with db(database) as connection:

        assert connection.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0] == 0

        assert not engine.read_marker(
            connection, "provisioned"
        )

        assert not engine.read_marker(
            connection, "tree_demo_v012"
        )


def test_real_startup_recovery_and_restart(tmp_path):

    root = tmp_path / "startup"

    failed = run_startup(root)

    assert failed.returncode != 0

    first = run_startup(root, PASSWORD_A)

    assert first.returncode == 0, first.stderr

    assert "STARTUP_OK" in first.stdout

    database = root / "Aeronex-v010" / "data.db"

    before = verify_installation(database)

    assert before["digest"] == digest(
        PASSWORD_A, before["salt"]
    )

    for password in (None, PASSWORD_B):

        result = run_startup(root, password)

        assert result.returncode == 0, result.stderr

        assert "STARTUP_OK" in result.stdout

        assert verify_installation(database) == before


@pytest.mark.parametrize(
    "workers", [2, 4]
)
def test_simultaneous_real_startup(
    tmp_path, workers
):

    root = tmp_path / "simultaneous"

    passwords = [
        PASSWORD_A + str(index)
        for index in range(workers)
    ]

    barrier = threading.Barrier(workers)

    def start(password):

        barrier.wait(timeout=15)

        return run_startup(root, password)

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        futures = [
            executor.submit(start, password)
            for password in passwords
        ]

        results = [
            future.result(timeout=110)
            for future in futures
        ]

    for result in results:

        assert result.returncode == 0, (
            result.stdout + result.stderr
        )

        assert "STARTUP_OK" in result.stdout

    database = root / "Aeronex-v010" / "data.db"

    admin = verify_installation(database)

    matching = [
        password
        for password in passwords
        if admin["digest"] == digest(
            password, admin["salt"]
        )
    ]

    assert len(matching) == 1


def test_existing_installation_without_admin(
    tmp_path
):

    root = tmp_path / "startup"

    result = run_startup(root, PASSWORD_A)

    assert result.returncode == 0, result.stderr

    database = root / "Aeronex-v010" / "data.db"

    with db(database) as connection:

        connection.execute(
            "UPDATE users SET digest='!disabled' "
            "WHERE role='01'"
        )

        connection.commit()

        before = [
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM users ORDER BY name"
            )
        ]

    result = run_startup(root, PASSWORD_B)

    assert result.returncode != 0

    assert "ProvisioningError" in result.stderr

    assert "STARTUP_OK" not in result.stdout

    with db(database) as connection:

        after = [
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM users ORDER BY name"
            )
        ]

        assert after == before

        assert engine.read_marker(
            connection, "provisioned"
        )
