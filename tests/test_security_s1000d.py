from pathlib import Path
import hashlib

import pytest

from backend.s1000d import validation_persistence as persistence

from backend.s1000d.repository import store_data_module

from backend.s1000d.revision import (
    RevisionPermissionError,
    ReleaseValidationError,
    change_revision_status
)

from backend.s1000d.validation_history import (
    get_validation_history,
    get_latest_validation,
    get_validation_summary
)

from backend.s1000d.validation_freshness import (
    check_validation_freshness
)

from backend.s1000d.fingerprinting import (
    canonical_checksum,
    schema_bundle_manifest
)


pytestmark = [
    pytest.mark.integration,
    pytest.mark.security
]


ADMIN = {
    "name": "testadmin",
    "role": "01"
}


@pytest.fixture
def revision_environment(isolated_connection):

    connection = isolated_connection

    fixture = (
        Path(__file__).parent
        / "fixtures"
        / "s1000d"
        / "official_bike_dm.xml"
    )

    data = fixture.read_bytes()

    assert hashlib.sha256(data).hexdigest() == (
        "0a4d68227d96c272a5f828e2c41dce04b0"
        "cc3f6178505e2183169cc7da8533ac"
    )

    result = store_data_module(connection, data)

    return connection, result["revision_id"]


def database_snapshot(connection):

    return {
        table: [
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM " + table + " ORDER BY rowid"
            )
        ]
        for table in (
            "s1000d_modules",
            "s1000d_revisions",
            "s1000d_validation",
            "audit_logs"
        )
    }


@pytest.mark.parametrize(
    "location",
    [
        "https://example.invalid/schema.xsd",
        "file:///synthetic/schema.xsd",
        "../schema.xsd",
        "https://www.s1000d.org/S1000D_5-0/xml_schema_flat/../schema.xsd",
        "https://www.s1000d.org/S1000D_5-0/xml_schema_flat/schema.xsd?test=1",
        "https://www.s1000d.org/S1000D_4-2/xml_schema_flat/schema.xsd",
        "https://www.s1000d.org.example.invalid/S1000D_5-0/xml_schema_flat/schema.xsd"
    ]
)
def test_schema_declaration_rejected(location):

    data = (
        '<dmodule xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        'xsi:noNamespaceSchemaLocation="' + location + '"/>'
    ).encode("utf-8")

    with pytest.raises(
        persistence.ValidationPersistenceError,
        match="Unsupported schema declaration"
    ):
        persistence.resolve_document_schema(data)


@pytest.mark.parametrize(
    "actor",
    [
        None,
        {"name": "testviewer", "role": "02"},
        {"name": "testlimited", "role": "03"},
        {"name": "testviewer", "role": "01"},
        {"name": "testlimited", "role": "01"},
        {"name": "nonexistent-admin", "role": "01"},
        {"name": "testadmin", "role": "02"}
    ]
)
def test_validation_authorization(
    revision_environment, actor
):

    connection, revision_id = revision_environment

    before = database_snapshot(connection)

    with pytest.raises(RevisionPermissionError):

        persistence.validate_revision(
            connection, revision_id, actor
        )

    assert not connection.in_transaction
    assert database_snapshot(connection) == before


@pytest.mark.parametrize(
    "operation",
    [
        get_validation_history,
        get_latest_validation,
        get_validation_summary,
        check_validation_freshness
    ]
)
@pytest.mark.parametrize(
    "actor",
    [
        {"name": "testviewer", "role": "02"},
        {"name": "testlimited", "role": "03"},
        {"name": "testviewer", "role": "01"}
    ]
)
def test_validation_read_authorization(
    revision_environment, operation, actor
):

    connection, revision_id = revision_environment

    before = database_snapshot(connection)

    with pytest.raises(RevisionPermissionError):

        operation(connection, revision_id, actor)

    assert database_snapshot(connection) == before
    assert not connection.in_transaction


@pytest.mark.parametrize(
    "column,value",
    [
        ("issue_number", "999"),
        ("in_work", "99"),
        ("language", "zz"),
        ("country", "ZZ")
    ]
)
def test_revision_identity_manipulation(
    revision_environment, column, value
):

    connection, revision_id = revision_environment

    connection.execute(
        f"UPDATE s1000d_revisions SET {column}=? WHERE id=?",
        (value, revision_id)
    )

    connection.commit()

    before = database_snapshot(connection)

    with pytest.raises(
        persistence.ValidationPersistenceError,
        match="Stored revision identity mismatch"
    ):

        persistence.validate_revision(
            connection, revision_id, _rbac_verified_test_admin(connection)
        )

    assert database_snapshot(connection) == before
    assert not connection.in_transaction


def test_validation_audit_failure_rollback(
    revision_environment, monkeypatch
):

    connection, revision_id = revision_environment

    before = database_snapshot(connection)

    def fail_audit(*args, **kwargs):

        raise RuntimeError(
            "Synthetic validation audit failure"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            persistence, "log_event", fail_audit
        )

        with pytest.raises(
            RuntimeError,
            match="Synthetic validation audit failure"
        ):

            persistence.validate_revision(
                connection, revision_id, _rbac_verified_test_admin(connection)
            )

    assert database_snapshot(connection) == before
    assert not connection.in_transaction

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()


def test_xsd_pass_does_not_unlock_release(
    revision_environment
):

    connection, revision_id = revision_environment

    result = persistence.validate_revision(
        connection, revision_id, _rbac_verified_test_admin(connection)
    )

    assert result["valid"] is True

    before = database_snapshot(connection)

    with pytest.raises(ReleaseValidationError):

        change_revision_status(
            connection,
            revision_id,
            "released",
            _rbac_verified_test_admin(connection)
        )

    assert database_snapshot(connection) == before

    assert connection.execute(
        "SELECT status FROM s1000d_revisions WHERE id=?",
        (revision_id,)
    ).fetchone()[0] == "draft"

    assert not connection.in_transaction


def test_validation_dependency_provenance(
    revision_environment
):

    connection, revision_id = revision_environment

    result = persistence.validate_revision(
        connection, revision_id, _rbac_verified_test_admin(connection)
    )

    assert result["valid"] is True

    provenance = result["provenance"]

    dependencies = provenance["schema_dependencies"]

    manifest = schema_bundle_manifest("5.0")

    installed = {
        item["path"]: item["sha256"]
        for item in manifest["files"]
    }

    assert dependencies

    assert provenance["dependency_count"] == len(
        dependencies
    )

    assert provenance["dependency_checksum"] == (
        canonical_checksum(dependencies)
    )

    assert provenance["schema_bundle_checksum"] == (
        canonical_checksum(manifest)
    )

    names = [item["path"] for item in dependencies]

    assert len(names) == len(set(names))

    for dependency in dependencies:

        assert installed[dependency["path"]] == (
            dependency["sha256"]
        )

    latest = get_latest_validation(
        connection, revision_id, _rbac_verified_test_admin(connection)
    )

    assert latest["error_details"]["provenance"] == (
        provenance
    )


def _rbac_verified_test_admin(connection):

    row = connection.execute(
        "SELECT user_id, name, role FROM users "
        "WHERE name=? AND role=? "
        "AND digest!='!disabled'",
        ("testadmin", "01")
    ).fetchone()

    assert row is not None
    assert row["user_id"]

    return dict(row)

