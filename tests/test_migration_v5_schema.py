import pytest

from backend.database.provider import sqlite3
from backend.database.migrations import (
    _apply_legacy_schema,
    SCHEMA_VERSION,
)
from backend.database import migration_v5 as migration
from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)
from backend.permissions.reference_integrity import (
    verify_permission_references,
)

pytestmark = pytest.mark.security


@pytest.fixture(params=(0, 1))
def v4(request):
    connection = sqlite3.connect(":memory:")

    try:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute(
            "PRAGMA recursive_triggers="
            + str(request.param)
        )

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "CREATE TABLE users("
            "name TEXT PRIMARY KEY,"
            "role TEXT,"
            "salt TEXT,"
            "digest TEXT)"
        )

        connection.execute(
            "CREATE TABLE records("
            "id INTEGER PRIMARY KEY,"
            "code TEXT,"
            "title TEXT,"
            "kind TEXT,"
            "platform TEXT,"
            "part TEXT,"
            "restricted INTEGER,"
            "filename TEXT,"
            "stored TEXT)"
        )

        connection.execute(
            "CREATE TABLE backgrounds("
            "slot TEXT PRIMARY KEY,stored TEXT)"
        )

        connection.execute(
            "CREATE TABLE settings("
            "key TEXT PRIMARY KEY,value TEXT)"
        )

        _apply_legacy_schema(connection)

        connection.execute(
            "INSERT INTO users(name,role,digest) "
            "VALUES('admin','01','synthetic')"
        )

        connection.execute(
            "INSERT INTO users(name,role,digest) "
            "VALUES('limited','03','synthetic')"
        )

        connection.execute(
            "INSERT INTO records(id,code,title,kind) "
            "VALUES(1,'ROOT','Root','topic')"
        )

        connection.execute(
            "INSERT INTO records(id,code,title,kind) "
            "VALUES(2,'ROOT','Document','document')"
        )

        connection.execute(
            "INSERT INTO user_permissions("
            "user_id,scope,target,granted_by) "
            "SELECT l.user_id,'record','2',a.user_id "
            "FROM users l,users a "
            "WHERE l.name='limited' AND a.name='admin'"
        )

        connection.execute("PRAGMA main.user_version=4")
        connection.commit()
        connection.execute("BEGIN IMMEDIATE")

        yield connection

    finally:
        connection.close()


def version(connection):
    return connection.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0]


def table_names(connection):
    return {
        row[0]
        for row in connection.execute(
            "SELECT name FROM main.sqlite_master "
            "WHERE type='table'"
        )
    }


def legacy_rows(connection):
    return {
        table: connection.execute(
            "SELECT * FROM " + table + " ORDER BY rowid"
        ).fetchall()
        for table in (
            "records",
            "user_permissions",
            "audit_logs",
            "s1000d_modules",
            "s1000d_revisions",
            "s1000d_validation",
            "backgrounds",
            "settings",
        )
    }


def test_candidate_installation(v4):
    result = migration.install_v5_candidate_schema(v4)

    assert result == schema_fingerprint(v4)
    assert len(result) == 64
    assert verify_permission_references(v4) is True
    assert v4.in_transaction
    assert version(v4) == 4


def test_production_version_unchanged(v4):
    migration.install_v5_candidate_schema(v4)

    assert SCHEMA_VERSION == 4
    assert version(v4) == 4


def test_all_installers_registered():
    assert len(migration.INSTALLERS) == 11

    assert len({
        installer.__name__
        for installer in migration.INSTALLERS
    }) == 11


def test_candidate_tables_created(v4):
    migration.install_v5_candidate_schema(v4)

    assert {
        "departments",
        "department_permissions",
        "individual_permissions_v2",
        "user_identity_registry",
        "record_identity_registry",
        "individual_permission_revocations",
        "department_permission_revocations",
        "individual_permissions_v2_branch_bindings",
        "department_permissions_branch_bindings",
    }.issubset(table_names(v4))


def test_legacy_data_preserved(v4):
    before = legacy_rows(v4)

    users = v4.execute(
        "SELECT name,role,digest,user_id "
        "FROM users ORDER BY name"
    ).fetchall()

    migration.install_v5_candidate_schema(v4)

    assert legacy_rows(v4) == before

    assert v4.execute(
        "SELECT name,role,digest,user_id "
        "FROM users ORDER BY name"
    ).fetchall() == users

    assert v4.execute(
        "SELECT department_id FROM users"
    ).fetchall() == [(None,), (None,)]


def test_no_automatic_permission_transfer(v4):
    migration.install_v5_candidate_schema(v4)

    assert v4.execute(
        "SELECT COUNT(*) FROM user_permissions"
    ).fetchone()[0] == 1

    for table in (
        "individual_permissions_v2",
        "department_permissions",
        "departments",
    ):
        assert v4.execute(
            "SELECT COUNT(*) FROM " + table
        ).fetchone()[0] == 0


def test_identity_backfill(v4):
    migration.install_v5_candidate_schema(v4)

    assert v4.execute(
        "SELECT COUNT(*) FROM user_identity_registry"
    ).fetchone()[0] == 2

    assert v4.execute(
        "SELECT COUNT(*) FROM record_identity_registry"
    ).fetchone()[0] == 2


def test_caller_rollback(v4):
    before = schema_fingerprint(v4)
    rows = legacy_rows(v4)

    migration.install_v5_candidate_schema(v4)

    v4.rollback()
    v4.execute("BEGIN IMMEDIATE")

    assert schema_fingerprint(v4) == before
    assert legacy_rows(v4) == rows
    assert version(v4) == 4


@pytest.mark.parametrize("position", range(11))
def test_every_installer_failure_rolls_back(
    v4, monkeypatch, position
):
    before = schema_fingerprint(v4)
    rows = legacy_rows(v4)
    installers = list(migration.INSTALLERS)

    original = installers[position]

    def fail_after_install(connection):
        original(connection)
        raise RuntimeError("Injected installer failure")

    installers[position] = fail_after_install

    monkeypatch.setattr(
        migration, "INSTALLERS", tuple(installers)
    )

    with pytest.raises(
        RuntimeError, match="Injected installer failure"
    ):
        migration.install_v5_candidate_schema(v4)

    assert v4.in_transaction
    assert schema_fingerprint(v4) == before
    assert legacy_rows(v4) == rows
    assert version(v4) == 4


def test_final_verification_failure_rolls_back(
    v4, monkeypatch
):
    before = schema_fingerprint(v4)

    def fail(connection):
        raise RuntimeError("Injected verification failure")

    monkeypatch.setattr(
        migration, "verify_permission_references", fail
    )

    with pytest.raises(
        RuntimeError, match="Injected verification failure"
    ):
        migration.install_v5_candidate_schema(v4)

    assert schema_fingerprint(v4) == before
    assert version(v4) == 4


@pytest.mark.parametrize(
    "invalid_version", (0, 1, 2, 3, 5, 6, 999)
)
def test_wrong_version_rejected(v4, invalid_version):
    v4.execute(
        "PRAGMA main.user_version=" + str(invalid_version)
    )

    before = schema_fingerprint(v4)

    with pytest.raises(migration.V5SchemaError):
        migration.install_v5_candidate_schema(v4)

    assert schema_fingerprint(v4) == before
    assert version(v4) == invalid_version


def test_repeated_installation_rejected(v4):
    migration.install_v5_candidate_schema(v4)
    before = schema_fingerprint(v4)

    with pytest.raises(migration.V5SchemaError):
        migration.install_v5_candidate_schema(v4)

    assert schema_fingerprint(v4) == before


def test_temporary_shadow_rejected(v4):
    v4.execute(
        "CREATE TEMP TABLE users(name TEXT)"
    )

    with pytest.raises(
        migration.V5SchemaError, match="Temporary schema"
    ):
        migration.install_v5_candidate_schema(v4)


def test_attached_database_rejected(v4):
    v4.execute("ATTACH DATABASE ':memory:' AS extra")

    with pytest.raises(
        migration.V5SchemaError, match="Attached databases"
    ):
        migration.install_v5_candidate_schema(v4)


def test_transaction_required(v4):
    v4.rollback()

    with pytest.raises(RuntimeError):
        migration.install_v5_candidate_schema(v4)


def test_foreign_keys_required(v4):
    v4.rollback()
    v4.execute("PRAGMA foreign_keys=OFF")
    v4.execute("BEGIN IMMEDIATE")

    with pytest.raises(RuntimeError):
        migration.install_v5_candidate_schema(v4)


def test_query_only_rejected(v4):
    v4.execute("PRAGMA query_only=ON")

    try:
        with pytest.raises(RuntimeError):
            migration.install_v5_candidate_schema(v4)
    finally:
        v4.execute("PRAGMA query_only=OFF")


def test_committed_candidate_remains_v4(v4):
    fingerprint = migration.install_v5_candidate_schema(v4)

    v4.commit()
    v4.execute("BEGIN IMMEDIATE")

    assert schema_fingerprint(v4) == fingerprint
    assert version(v4) == 4
    assert verify_permission_references(v4) is True
