import os
import sys
import atexit
import secrets
from backend.database.provider import sqlite3
import tempfile

from pathlib import Path
from contextlib import closing
from unittest.mock import patch

import pytest


PROJECT_ROOT = Path(__file__).resolve().parent.parent

if "backend.config" in sys.modules:
    raise RuntimeError(
        "Unsafe test startup: backend.config already imported"
    )

if "main" in sys.modules:
    raise RuntimeError(
        "Unsafe test startup: main already imported"
    )


_previous_localappdata = os.environ.get("LOCALAPPDATA")

_live_data = (
    Path(_previous_localappdata or str(PROJECT_ROOT))
    / "Aeronex-v010"
).resolve()

_test_environment = tempfile.TemporaryDirectory(
    prefix="aeronex_pytest_"
)

TEST_ROOT = Path(_test_environment.name).resolve()

os.environ["LOCALAPPDATA"] = str(TEST_ROOT)

TEST_DATA = TEST_ROOT / "Aeronex-v010"

TEST_PASSWORD = secrets.token_urlsafe(24)


def cleanup_environment():

    if _previous_localappdata is None:
        os.environ.pop("LOCALAPPDATA", None)
    else:
        os.environ["LOCALAPPDATA"] = _previous_localappdata

    _test_environment.cleanup()


atexit.register(cleanup_environment)


from backend.config import DATA, FILES
from backend.database.db import db
from backend.database.migrations import migrate, SCHEMA_VERSION
from backend.authentication.auth import save_user


if DATA.resolve() != TEST_DATA.resolve():
    raise RuntimeError("Test database isolation failed")

if DATA.resolve() == _live_data:
    raise RuntimeError("Live database access blocked")

if TEST_ROOT not in FILES.resolve().parents:
    raise RuntimeError("Test file storage isolation failed")


def initialize_test_database():

    with closing(db()) as connection:

        connection.executescript('''
            CREATE TABLE users(
                name TEXT PRIMARY KEY,
                role TEXT,
                salt TEXT,
                digest TEXT
            );

            CREATE TABLE records(
                id INTEGER PRIMARY KEY,
                code TEXT,
                title TEXT,
                kind TEXT,
                platform TEXT,
                part TEXT,
                restricted INTEGER,
                filename TEXT,
                stored TEXT
            );

            CREATE TABLE backgrounds(
                slot TEXT PRIMARY KEY,
                stored TEXT
            );

            CREATE TABLE settings(
                key TEXT PRIMARY KEY,
                value TEXT
            );
        ''')

        connection.commit()

        with patch.object(
            Path,
            "home",
            return_value=TEST_ROOT
        ):
            migrate(connection)

        for name, role in (
            ("testadmin", "01"),
            ("testviewer", "02"),
            ("testlimited", "03")
        ):
            save_user(
                connection,
                name,
                TEST_PASSWORD,
                role
            )

        connection.execute(
            "INSERT INTO settings VALUES(?,?)",
            ("provisioned", "1")
        )

        connection.execute(
            "INSERT INTO settings VALUES(?,?)",
            ("tree_demo_v012", "1")
        )

        connection.commit()

        version = connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0]

        if version != SCHEMA_VERSION:
            raise RuntimeError("Test schema mismatch")

        integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        if integrity != "ok":
            raise RuntimeError("Test database integrity failed")

        if connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall():
            raise RuntimeError("Test foreign key check failed")


initialize_test_database()


# Historical V4 regression application.
# The production entry point remains explicitly V5.
# Only this isolated test startup uses the V4 baseline.

def _initialize_legacy_test_application():
    import importlib
    from backend.database import migrations

    if DATA.resolve() != TEST_DATA.resolve():
        raise RuntimeError("Unsafe legacy test startup")

    if TEST_ROOT not in DATA.resolve().parents:
        raise RuntimeError("Test root mismatch")

    if DATA.resolve() == _live_data:
        raise RuntimeError("Live database access blocked")

    original_migrate = migrations.migrate

    def migrate_legacy_startup(connection, *, target_version=4, unified=False):
        if target_version != 5:
            raise RuntimeError(
                "Unexpected application migration target"
            )

        database = next(
            row[2]
            for row in connection.execute("PRAGMA database_list")
            if row[1] == "main"
        )

        if not database:
            raise RuntimeError(
                "Expected isolated file-backed database"
            )

        database_path = Path(database).resolve()

        if DATA.resolve() not in database_path.parents:
            raise RuntimeError(
                "Legacy startup outside isolated storage"
            )

        return original_migrate(
            connection,
            target_version=4
        )

    with patch.object(
        migrations,
        "migrate",
        migrate_legacy_startup
    ):
        application = importlib.import_module("main")

    # Do not leave a test migration wrapper in the app.
    application.migrate = original_migrate

    with closing(db()) as connection:
        version = connection.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0]

        if version != 4:
            raise RuntimeError(
                "Historical regression schema mismatch"
            )

    return application




_initialize_legacy_test_application()


# Independent synthetic S1000D baseline.
# Never clone the mutable shared regression database
# after test execution has started.

_S1000D_V4_SEED = TEST_ROOT / "s1000d_pristine_v4.db"

with closing(db()) as _source:
    assert _source.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] == 4

    for _table in (
        "s1000d_modules",
        "s1000d_revisions",
        "s1000d_validation",
        "s1000d_applicability",
        "s1000d_references",
        "s1000d_publication_items",
    ):
        assert _source.execute(
            "SELECT COUNT(*) FROM " + _table
        ).fetchone()[0] == 0

    with closing(
        sqlite3.connect(_S1000D_V4_SEED)
    ) as _target:
        _source.backup(_target)


def _copy_s1000d_seed(seed, destination):

    assert seed.resolve().parent == TEST_ROOT

    with closing(
        sqlite3.connect(
            seed.as_uri() + "?mode=ro",
            uri=True
        )
    ) as source:
        source.backup(destination)


@pytest.fixture
def legacy_s1000d_connection():

    # Only for historical corruption-detection tests.
    # V5 protection triggers must never be dropped.

    with closing(
        sqlite3.connect(":memory:")
    ) as connection:

        _copy_s1000d_seed(
            _S1000D_V4_SEED,
            connection
        )

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")

        assert connection.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0] == 4

        yield connection


@pytest.fixture(scope="session")
def s1000d_v5_seed():

    from backend.database.record_protection_v5 import (
        verify_record_protection,
    )

    seed = TEST_ROOT / "s1000d_pristine_v5.db"

    with closing(sqlite3.connect(seed)) as connection:
        _copy_s1000d_seed(
            _S1000D_V4_SEED,
            connection
        )

    with closing(db(seed)) as connection:

        migrate(
            connection,
            target_version=5,
            unified=True
        )

        assert connection.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0] == 5

        assert verify_record_protection(connection)

        assert not connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    return seed


@pytest.fixture
def fresh_s1000d_v5_connection(s1000d_v5_seed):

    from backend.database.record_protection_v5 import (
        verify_record_protection,
    )

    with closing(
        sqlite3.connect(":memory:")
    ) as connection:

        _copy_s1000d_seed(
            s1000d_v5_seed,
            connection
        )

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")

        assert connection.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0] == 5

        assert verify_record_protection(connection)

        yield connection


@pytest.fixture(scope="session")
def test_environment():

    return {
        "root": TEST_ROOT,
        "data": DATA,
        "files": FILES,
        "password": TEST_PASSWORD
    }


@pytest.fixture
def isolated_connection():

    with closing(sqlite3.connect(":memory:")) as connection:

        with closing(db()) as original:
            original.backup(connection)

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")

        yield connection


def pytest_report_header(config):

    return [
        "AERONEX Test Infrastructure V2",
        "Database isolation: ENABLED",
        "Synthetic test users: ENABLED",
        "Live database snapshot: NOT USED",
        "Schema version: " + str(SCHEMA_VERSION)
    ]


@pytest.fixture
def api_client(test_environment, tmp_path, monkeypatch):

    import importlib

    from fastapi.testclient import TestClient

    from backend.authentication.auth import sessions

    if DATA.resolve() != TEST_DATA.resolve():
        raise RuntimeError("Unsafe API test environment")

    api_database = tmp_path / "api_test.db"

    api_files = tmp_path / "files"
    api_files.mkdir()

    with closing(db()) as original:
        with closing(sqlite3.connect(api_database)) as copy:
            original.backup(copy)


    def managed_db():
        return db(api_database)


    sessions.clear()

    try:

        application = importlib.import_module("main")

        modules = [
            "main",
            "backend.authentication.auth",
            "backend.authentication.users",
            "backend.documents.routes",
            "backend.permissions.routes",
            "backend.audit.routes"
        ]

        for name in modules:

            module = importlib.import_module(name)

            if hasattr(module, "db"):
                monkeypatch.setattr(
                    module,
                    "db",
                    managed_db
                )

            if hasattr(module, "FILES"):
                monkeypatch.setattr(
                    module,
                    "FILES",
                    api_files
                )

        with TestClient(application.app) as client:

            yield {
                "client": client,
                "password": test_environment["password"],
                "database": api_database,
                "files": api_files
            }

    finally:

        sessions.clear()




@pytest.fixture(autouse=True)
def isolate_login_rate_limiter():
    """Isolate login rate limiter state between tests."""

    from backend.authentication.rate_limiter import (
        login_rate_limiter
    )

    login_rate_limiter.clear()

    try:
        yield
    finally:
        login_rate_limiter.clear()


@pytest.fixture(autouse=True)
def isolate_security_telemetry():
    """Prevent telemetry state leaking between tests."""

    from backend.authentication.security_telemetry import (
        security_telemetry
    )

    security_telemetry.clear()

    try:
        yield
    finally:
        security_telemetry.clear()
