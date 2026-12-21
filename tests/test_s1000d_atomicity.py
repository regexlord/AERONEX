import hashlib
import json
from backend.database.provider import sqlite3

from pathlib import Path
from importlib import import_module

import pytest

from backend.s1000d.repository import store_data_module
from backend.s1000d.revision import (
    change_revision_status,
    ReleaseValidationError
)
from backend.s1000d.validation_persistence import (
    validate_revision
)


revision_module = import_module(
    "backend.s1000d.revision"
)

validation_module = import_module(
    "backend.s1000d.validation_persistence"
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.s1000d
]

def _test_admin_identity(connection):
    row = connection.execute(
        "SELECT user_id, name, role FROM users "
        "WHERE name=? AND role=? "
        "AND digest!='!disabled'",
        ("testadmin", "01")
    ).fetchone()

    assert row is not None
    assert row["user_id"]

    return dict(row)

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "s1000d"
    / "official_bike_dm.xml"
)

EXPECTED_SHA256 = (
    "0a4d68227d96c272a5f828e2c41dce04b"
    "0cc3f6178505e2183169cc7da8533ac"
)


class InjectedFailure(RuntimeError):
    pass


@pytest.fixture
def xml_data():

    data = FIXTURE.read_bytes()

    assert hashlib.sha256(data).hexdigest() == (
        EXPECTED_SHA256
    )

    return data


def snapshot(connection):

    result = {}

    tables = connection.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type='table' "
        "AND name NOT LIKE 'sqlite_%' "
        "ORDER BY name"
    ).fetchall()

    for row in tables:

        table = row[0]

        result[table] = [
            tuple(item)
            for item in connection.execute(
                f'SELECT * FROM "{table}" ORDER BY rowid'
            )
        ]

    return result


def assert_integrity(connection):

    assert not connection.in_transaction

    assert [
        tuple(row)
        for row in connection.execute(
            "PRAGMA integrity_check"
        )
    ] == [("ok",)]

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


def revision_id(connection, xml_data):

    store_data_module(connection, xml_data)

    rows = connection.execute(
        "SELECT id FROM s1000d_revisions"
    ).fetchall()

    assert len(rows) == 1

    return rows[0][0]


def inject_audit_failure(
    patch,
    module,
    expected_action,
    failure_stage,
    before,
    verify_mutation,
    error_type=InjectedFailure
):

    original = module.log_event

    calls = []

    def failing_audit(connection, *args, **kwargs):

        assert connection.in_transaction

        assert kwargs["module"] == "s1000d"
        assert kwargs["action"] == expected_action

        calls.append(kwargs["action"])

        verify_mutation(connection)

        if failure_stage == "after-audit":

            original(connection, *args, **kwargs)

            assert connection.in_transaction

            assert connection.execute(
                "SELECT COUNT(*) FROM audit_logs"
            ).fetchone()[0] == (
                len(before["audit_logs"]) + 1
            )

        raise error_type("forced S1000D audit failure")

    patch.setattr(
        module,
        "log_event",
        failing_audit
    )

    return calls


@pytest.mark.parametrize(
    "table",
    [
        "s1000d_modules",
        "s1000d_revisions",
        "s1000d_validation"
    ]
)
@pytest.mark.parametrize(
    "failure_stage",
    ["before-insert", "after-insert"]
)
def test_repository_atomicity(
    isolated_connection,
    xml_data,
    table,
    failure_stage
):

    connection = isolated_connection

    before = snapshot(connection)

    timing = (
        "BEFORE"
        if failure_stage == "before-insert"
        else "AFTER"
    )

    connection.execute(
        f'''
        CREATE TEMP TRIGGER atomicity_failure
        {timing} INSERT ON {table}
        BEGIN
            SELECT RAISE(
                ABORT,
                'forced repository failure'
            );
        END
        '''
    )

    try:

        with pytest.raises(
            sqlite3.IntegrityError,
            match="forced repository failure"
        ):

            store_data_module(
                connection,
                xml_data
            )

    finally:

        connection.execute(
            "DROP TRIGGER atomicity_failure"
        )

    assert snapshot(connection) == before

    assert_integrity(connection)

    store_data_module(connection, xml_data)

    after = snapshot(connection)

    for name in [
        "s1000d_modules",
        "s1000d_revisions",
        "s1000d_validation"
    ]:

        assert len(after[name]) == (
            len(before[name]) + 1
        )

    assert_integrity(connection)


def test_duplicate_import_preserves_database(
    isolated_connection,
    xml_data
):

    connection = isolated_connection

    store_data_module(connection, xml_data)

    before = snapshot(connection)

    store_data_module(connection, xml_data)

    assert snapshot(connection) == before

    assert_integrity(connection)


@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
@pytest.mark.parametrize(
    "error_type",
    [InjectedFailure, KeyboardInterrupt]
)
def test_revision_status_atomicity(
    isolated_connection,
    xml_data,
    monkeypatch,
    failure_stage,
    error_type
):

    connection = isolated_connection

    rid = revision_id(connection, xml_data)

    # Synthetic released state in isolated test DB.
    # Production release authorization is not bypassed.

    connection.execute(
        "UPDATE s1000d_revisions "
        "SET status='released' WHERE id=?",
        (rid,)
    )

    connection.commit()

    before = snapshot(connection)

    def verify_mutation(active_connection):

        row = active_connection.execute(
            "SELECT status FROM s1000d_revisions "
            "WHERE id=?",
            (rid,)
        ).fetchone()

        assert row[0] == "obsolete"

    with monkeypatch.context() as patch:

        calls = inject_audit_failure(
            patch,
            revision_module,
            "REVISION_STATUS_CHANGED",
            failure_stage,
            before,
            verify_mutation,
            error_type
        )

        with pytest.raises(
            error_type,
            match="forced S1000D audit failure"
        ):

            change_revision_status(
                connection,
                rid,
                "obsolete",
                _test_admin_identity(connection)
            )

    assert calls == ["REVISION_STATUS_CHANGED"]

    assert snapshot(connection) == before

    assert_integrity(connection)

    change_revision_status(
        connection,
        rid,
        "obsolete",
        _test_admin_identity(connection)
    )

    verify_mutation(connection)

    after = snapshot(connection)

    assert len(after["audit_logs"]) == (
        len(before["audit_logs"]) + 1
    )

    assert_integrity(connection)


@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
@pytest.mark.parametrize(
    "error_type",
    [InjectedFailure, KeyboardInterrupt]
)
def test_validation_persistence_atomicity(
    isolated_connection,
    xml_data,
    monkeypatch,
    failure_stage,
    error_type
):

    connection = isolated_connection

    rid = revision_id(connection, xml_data)

    before = snapshot(connection)

    def verify_mutation(active_connection):

        rows = active_connection.execute(
            "SELECT * FROM s1000d_validation "
            "WHERE revision_id=? "
            "AND validation_type='xsd'",
            (rid,)
        ).fetchall()

        assert len(rows) == 1

        row = dict(rows[0])

        assert row["result"] == "passed"
        assert row["standard_issue"] == "5.0"

        assert row["schema_name"] == (
            "appliccrossreftable.xsd"
        )

        assert row["document_checksum"] == (
            EXPECTED_SHA256
        )

        assert len(row["schema_checksum"]) == 64

        assert len(
            row["schema_bundle_checksum"]
        ) == 64

        assert row["validated_by"]
        assert row["engine_version"]

        details = json.loads(
            row["error_details"]
        )

        assert details["format_version"] == 1

        assert details["provenance"][
            "document_checksum"
        ] == EXPECTED_SHA256

        binding = active_connection.execute(
            "SELECT standard_issue,schema_name "
            "FROM s1000d_revisions WHERE id=?",
            (rid,)
        ).fetchone()

        assert tuple(binding) == (
            "5.0",
            "appliccrossreftable.xsd"
        )

    with monkeypatch.context() as patch:

        calls = inject_audit_failure(
            patch,
            validation_module,
            "XSD_VALIDATION_COMPLETED",
            failure_stage,
            before,
            verify_mutation,
            error_type
        )

        with pytest.raises(
            error_type,
            match="forced S1000D audit failure"
        ):

            validate_revision(
                connection,
                rid,
                _test_admin_identity(connection)
            )

    assert calls == ["XSD_VALIDATION_COMPLETED"]

    assert snapshot(connection) == before

    assert_integrity(connection)

    validate_revision(
        connection,
        rid,
        _test_admin_identity(connection)
    )

    verify_mutation(connection)

    after = snapshot(connection)

    assert len(after["s1000d_validation"]) == (
        len(before["s1000d_validation"]) + 1
    )

    assert len(after["audit_logs"]) == (
        len(before["audit_logs"]) + 1
    )

    assert_integrity(connection)


@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
def test_failed_xsd_result_atomicity(
    isolated_connection,
    xml_data,
    monkeypatch,
    failure_stage
):

    connection = isolated_connection

    rid = revision_id(connection, xml_data)

    before = snapshot(connection)

    original_validator = validation_module.validate_xsd

    def simulated_failed_validation(*args, **kwargs):

        result = original_validator(
            *args,
            **kwargs
        )

        assert result["valid"] is True

        result = dict(result)

        result["valid"] = False
        result["result"] = "failed"

        result["errors"] = [
            {"message": "Synthetic XSD failure"}
        ]

        return result

    def verify_mutation(active_connection):

        row = active_connection.execute(
            "SELECT result FROM s1000d_validation "
            "WHERE revision_id=? "
            "AND validation_type='xsd'",
            (rid,)
        ).fetchone()

        assert row is not None
        assert row[0] == "failed"

    monkeypatch.setattr(
        validation_module,
        "validate_xsd",
        simulated_failed_validation
    )

    with monkeypatch.context() as patch:

        calls = inject_audit_failure(
            patch,
            validation_module,
            "XSD_VALIDATION_COMPLETED",
            failure_stage,
            before,
            verify_mutation
        )

        with pytest.raises(InjectedFailure):

            validate_revision(
                connection,
                rid,
                _test_admin_identity(connection)
            )

    assert calls == ["XSD_VALIDATION_COMPLETED"]

    assert snapshot(connection) == before

    assert_integrity(connection)

    # A failed validation is a valid persisted outcome
    # when the database operation itself succeeds.

    validate_revision(
        connection,
        rid,
        _test_admin_identity(connection)
    )

    verify_mutation(connection)

    after = snapshot(connection)

    assert len(after["s1000d_validation"]) == (
        len(before["s1000d_validation"]) + 1
    )

    assert len(after["audit_logs"]) == (
        len(before["audit_logs"]) + 1
    )

    audit = connection.execute(
        "SELECT result FROM audit_logs "
        "WHERE action='XSD_VALIDATION_COMPLETED'"
    ).fetchall()

    assert [row[0] for row in audit] == ["failed"]

    assert_integrity(connection)


def test_validator_exception_preserves_database(
    isolated_connection,
    xml_data,
    monkeypatch
):

    connection = isolated_connection

    rid = revision_id(connection, xml_data)

    before = snapshot(connection)

    def failing_validator(*args, **kwargs):

        assert connection.in_transaction

        raise InjectedFailure(
            "forced validator failure"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            validation_module,
            "validate_xsd",
            failing_validator
        )

        with pytest.raises(
            InjectedFailure,
            match="forced validator failure"
        ):

            validate_revision(
                connection,
                rid,
                _test_admin_identity(connection)
            )

    assert snapshot(connection) == before

    assert_integrity(connection)

    validate_revision(
        connection,
        rid,
        _test_admin_identity(connection)
    )

    assert_integrity(connection)


def test_release_lock_preserves_database(
    isolated_connection,
    xml_data
):

    connection = isolated_connection

    rid = revision_id(connection, xml_data)

    validate_revision(
        connection,
        rid,
        _test_admin_identity(connection)
    )

    before = snapshot(connection)

    with pytest.raises(ReleaseValidationError):

        change_revision_status(
            connection,
            rid,
            "released",
            _test_admin_identity(connection)
        )

    assert snapshot(connection) == before

    assert_integrity(connection)
