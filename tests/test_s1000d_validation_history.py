
from backend.database.provider import sqlite3
import pytest

from pathlib import Path
from zipfile import ZipFile
from io import BytesIO

from backend.config import DATA

from backend.s1000d.repository import (
    store_data_module
)

from backend.s1000d.validation_persistence import (
    validate_revision
)

from backend.s1000d.validation_history import (
    get_validation_history,
    get_latest_validation,
    get_validation_summary,
    ValidationHistoryError
)


@pytest.fixture
def environment(isolated_connection):

    import hashlib
    import json
    from pathlib import Path

    connection = isolated_connection

    directory = (
        Path(__file__).resolve().parent
        / "fixtures"
        / "s1000d"
    )

    fixture = directory / "aeronex_synthetic_dm.xml"
    manifest_path = directory / "fixture_manifest.json"

    manifest = json.loads(
        manifest_path.read_text(encoding="utf-8")
    )

    data = fixture.read_bytes()

    checksum = hashlib.sha256(data).hexdigest()

    assert len(data) == manifest["size"]
    assert checksum == manifest["sha256"]

    actor_row = connection.execute("""
        SELECT user_id, name, role
        FROM users
        WHERE name='testadmin'
        AND role='01'
        AND digest!='!disabled'
    """).fetchone()

    assert actor_row is not None

    actor = dict(actor_row)

    stored = store_data_module(
        connection,
        data
    )

    assert stored["result"] == "created"

    revision_id = stored["revision_id"]

    yield connection, revision_id, actor



def test_initial_history(environment):

    connection, revision_id, actor = environment

    history = get_validation_history(
        connection, revision_id, actor
    )

    assert len(history) == 1


def test_no_xsd_validation(environment):

    connection, revision_id, actor = environment

    assert get_latest_validation(
        connection, revision_id, actor
    ) is None


def test_validation_history(environment):

    connection, revision_id, actor = environment

    validate_revision(
        connection, revision_id, actor
    )

    history = get_validation_history(
        connection, revision_id, actor
    )

    assert len(history) == 2


def test_repeated_validation(environment):

    connection, revision_id, actor = environment

    first = validate_revision(
        connection, revision_id, actor
    )

    second = validate_revision(
        connection, revision_id, actor
    )

    assert first["validation_id"] != second["validation_id"]

    history = get_validation_history(
        connection,
        revision_id,
        actor,
        validation_type="xsd"
    )

    assert len(history) == 2


def test_latest_validation(environment):

    connection, revision_id, actor = environment

    validate_revision(
        connection, revision_id, actor
    )

    second = validate_revision(
        connection, revision_id, actor
    )

    latest = get_latest_validation(
        connection, revision_id, actor
    )

    assert latest["id"] == second["validation_id"]


def test_type_filter(environment):

    connection, revision_id, actor = environment

    validate_revision(
        connection, revision_id, actor
    )

    history = get_validation_history(
        connection,
        revision_id,
        actor,
        validation_type="xsd"
    )

    assert len(history) == 1
    assert history[0]["validation_type"] == "xsd"


def test_pagination(environment):

    connection, revision_id, actor = environment

    validate_revision(
        connection, revision_id, actor
    )

    validate_revision(
        connection, revision_id, actor
    )

    first = get_validation_history(
        connection, revision_id, actor,
        limit=1, offset=0
    )

    second = get_validation_history(
        connection, revision_id, actor,
        limit=1, offset=1
    )

    assert len(first) == 1
    assert len(second) == 1
    assert first[0]["id"] != second[0]["id"]


def test_validator_identity(environment):

    connection, revision_id, actor = environment

    validate_revision(
        connection, revision_id, actor
    )

    latest = get_latest_validation(
        connection, revision_id, actor
    )

    assert latest["validated_by"]
    assert latest["validator_username"] == actor["name"]


def test_provenance_details(environment):

    connection, revision_id, actor = environment

    result = validate_revision(
        connection, revision_id, actor
    )

    latest = get_latest_validation(
        connection, revision_id, actor
    )

    assert latest["error_details"]["provenance"] == (
        result["provenance"]
    )


def test_validation_summary(environment):

    connection, revision_id, actor = environment

    validate_revision(
        connection, revision_id, actor
    )

    validate_revision(
        connection, revision_id, actor
    )

    summary = get_validation_summary(
        connection, revision_id, actor
    )

    assert summary["total"] == 3
    assert summary["passed"] == 3
    assert summary["failed"] == 0
    assert summary["by_type"]["xsd"]["total"] == 2


def test_missing_revision(environment):

    connection, revision_id, actor = environment

    with pytest.raises(ValidationHistoryError):

        get_validation_history(
            connection,
            "missing-revision",
            actor
        )


@pytest.mark.parametrize("limit", [0, -1, 1001, "10"])
def test_invalid_limit(environment, limit):

    connection, revision_id, actor = environment

    with pytest.raises(ValidationHistoryError):

        get_validation_history(
            connection,
            revision_id,
            actor,
            limit=limit
        )


def test_invalid_offset(environment):

    connection, revision_id, actor = environment

    with pytest.raises(ValidationHistoryError):

        get_validation_history(
            connection,
            revision_id,
            actor,
            offset=-1
        )
