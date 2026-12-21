
import json
import pytest

from test_s1000d_validation_history import environment

from backend.s1000d.validation_persistence import (
    validate_revision
)

from backend.s1000d import validation_freshness

from backend.s1000d.validation_freshness import (
    check_validation_freshness
)


@pytest.fixture
def isolated_connection(legacy_s1000d_connection):
    return legacy_s1000d_connection


def check(environment):

    connection, revision_id, actor = environment

    return check_validation_freshness(
        connection,
        revision_id,
        actor
    )


def validate(environment):

    connection, revision_id, actor = environment

    return validate_revision(
        connection,
        revision_id,
        actor
    )


def test_not_validated(environment):

    result = check(environment)

    assert result["status"] == "NOT_VALIDATED"
    assert result["current"] is False
    assert result["revalidation_required"] is True


def test_current_validation(environment):

    validate(environment)

    result = check(environment)

    assert result["status"] == "CURRENT"
    assert result["current"] is True
    assert result["revalidation_required"] is False
    assert result["reasons"] == []


@pytest.mark.security
@pytest.mark.parametrize("field", [
    "document_checksum",
    "schema_checksum",
    "schema_bundle_checksum",
    "engine_version",
    "standard_issue",
    "schema_name"
])
def test_changed_validation_record(environment, field):

    connection, revision_id, actor = environment

    result = validate(environment)

    connection.execute(
        f"UPDATE s1000d_validation SET {field}=? WHERE id=?",
        ("modified-value", result["validation_id"])
    )

    connection.commit()

    freshness = check(environment)

    assert freshness["status"] == "STALE"
    assert freshness["current"] is False


@pytest.mark.security
def test_failed_latest_validation(environment):

    connection, revision_id, actor = environment

    validate(environment)

    second = validate(environment)

    connection.execute("""
        UPDATE s1000d_validation
        SET result='failed'
        WHERE id=?
    """, (second["validation_id"],))

    connection.commit()

    result = check(environment)

    assert result["status"] == "FAILED"
    assert result["current"] is False


@pytest.mark.security
def test_document_corruption(environment):

    connection, revision_id, actor = environment

    validate(environment)

    connection.execute("""
        UPDATE s1000d_revisions
        SET xml_content=?
        WHERE id=?
    """, (b"<corrupted/>", revision_id))

    connection.commit()

    result = check(environment)

    assert result["status"] == "ERROR"
    assert result["current"] is False


@pytest.mark.security
def test_engine_upgrade(environment, monkeypatch):

    validate(environment)

    monkeypatch.setattr(
        validation_freshness,
        "VALIDATION_ENGINE_VERSION",
        "99.0.0"
    )

    assert check(environment)["status"] == "STALE"


@pytest.mark.security
def test_missing_provenance(environment):

    connection, revision_id, actor = environment

    result = validate(environment)

    connection.execute("""
        UPDATE s1000d_validation
        SET error_details='{}'
        WHERE id=?
    """, (result["validation_id"],))

    connection.commit()

    assert check(environment)["status"] == "STALE"


@pytest.mark.security
@pytest.mark.parametrize("field", [
    "lxml_version",
    "libxml_version",
    "fingerprint_version",
    "dependency_checksum",
    "dependency_count"
])
def test_provenance_change(environment, field):

    connection, revision_id, actor = environment

    result = validate(environment)

    row = connection.execute("""
        SELECT error_details
        FROM s1000d_validation
        WHERE id=?
    """, (result["validation_id"],)).fetchone()

    details = json.loads(row[0])

    details["provenance"][field] = "modified"

    connection.execute("""
        UPDATE s1000d_validation
        SET error_details=?
        WHERE id=?
    """, (
        json.dumps(details),
        result["validation_id"]
    ))

    connection.commit()

    assert check(environment)["status"] == "STALE"


def test_revalidation_restores_current(environment):

    connection, revision_id, actor = environment

    first = validate(environment)

    connection.execute("""
        UPDATE s1000d_validation
        SET engine_version='0.0.1'
        WHERE id=?
    """, (first["validation_id"],))

    connection.commit()

    assert check(environment)["status"] == "STALE"

    second = validate(environment)

    result = check(environment)

    assert result["status"] == "CURRENT"

    assert result["validation_id"] == (
        second["validation_id"]
    )


@pytest.mark.security
def test_freshness_is_read_only(environment):

    connection, revision_id, actor = environment

    validate(environment)

    before = connection.total_changes

    check(environment)

    assert connection.total_changes == before


@pytest.mark.security
def test_revision_schema_binding(environment):

    connection, revision_id, actor = environment

    validate(environment)

    connection.execute("""
        UPDATE s1000d_revisions
        SET schema_name='modified.xsd'
        WHERE id=?
    """, (revision_id,))

    connection.commit()

    assert check(environment)["status"] == "STALE"
