
import hashlib
import pytest

from contextlib import closing
from xml.etree import ElementTree as ET

from backend.database.db import db
from backend.s1000d.repository import (
    store_data_module,
    get_revision_xml,
    RepositoryError,
)
from backend.s1000d.applicability import (
    ApplicabilityError,
    ApplicabilityResult as R,
    evaluate_revision,
    evaluate_revision_batch,
)
from test_s1000d_importer import SAMPLE


def make_document(value, issue="091"):
    root = ET.fromstring(SAMPLE)

    section = root.find("identAndStatusSection")
    assert section is not None

    issue_info = section.find(".//issueInfo")
    assert issue_info is not None
    issue_info.set("issueNumber", issue)

    status = section.find("dmStatus")

    if status is None:
        status = ET.SubElement(section, "dmStatus")

    for old in status.findall("applic"):
        status.remove(old)

    applic = ET.SubElement(status, "applic")

    ET.SubElement(
        applic,
        "assert",
        {
            "applicPropertyType": "prodattr",
            "applicPropertyIdent": "platform",
            "applicPropertyValues": value,
        }
    )

    return ET.tostring(
        root,
        encoding="utf-8",
        xml_declaration=True
    )


@pytest.fixture
def stored_revisions():
    with closing(db()) as connection:

        data_a = make_document("TB2", "091")
        data_b = make_document("AKINCI", "092")

        first = store_data_module(connection, data_a)
        second = store_data_module(connection, data_b)

        assert first["module_id"] == second["module_id"]

        yield (
            connection,
            first["revision_id"],
            second["revision_id"],
            data_a,
        )


def test_real_repository_roundtrip(stored_revisions):
    connection, first, _, data = stored_revisions

    assert get_revision_xml(connection, first) == data

    assert evaluate_revision(
        connection,
        first,
        {("prodattr", "platform"): "TB2"}
    ) is R.APPLICABLE


def test_real_revision_batch(stored_revisions):
    connection, first, second, _ = stored_revisions

    result = evaluate_revision_batch(
        connection,
        [first, second],
        {("prodattr", "platform"): "TB2"}
    )

    assert result == {
        first: R.APPLICABLE,
        second: R.NOT_APPLICABLE,
    }

    assert not connection.in_transaction


def test_unknown_configuration(stored_revisions):
    connection, first, second, _ = stored_revisions

    assert evaluate_revision_batch(
        connection, [first, second], {}
    ) == {
        first: R.UNKNOWN,
        second: R.UNKNOWN,
    }


def test_multiple_configurations(stored_revisions):
    connection, first, second, _ = stored_revisions

    result = evaluate_revision_batch(
        connection,
        [first, second],
        {("prodattr", "platform"): ["TB2", "AKINCI"]}
    )

    assert result == {
        first: R.UNKNOWN,
        second: R.UNKNOWN,
    }


def test_duplicate_revisions_rejected(stored_revisions):
    connection, first, _, _ = stored_revisions

    with pytest.raises(ApplicabilityError):
        evaluate_revision_batch(
            connection, [first, first], {}
        )


def test_missing_revision_fails_closed(stored_revisions):
    connection, first, _, _ = stored_revisions

    with pytest.raises(RepositoryError):
        evaluate_revision_batch(
            connection,
            [first, "nonexistent-revision"],
            {}
        )

    assert not connection.in_transaction


def test_batch_limit(stored_revisions):
    connection, _, _, _ = stored_revisions

    with pytest.raises(ApplicabilityError):
        evaluate_revision_batch(
            connection,
            [str(i) for i in range(501)],
            {}
        )


def test_empty_batch(stored_revisions):
    connection, _, _, _ = stored_revisions

    assert evaluate_revision_batch(
        connection, [], {}
    ) == {}


def test_repository_remains_unchanged(stored_revisions):
    connection, first, second, data = stored_revisions

    before = connection.execute(
        "SELECT id, checksum, status "
        "FROM s1000d_revisions ORDER BY id"
    ).fetchall()

    evaluate_revision_batch(
        connection,
        [first, second],
        {("prodattr", "platform"): "TB2"}
    )

    after = connection.execute(
        "SELECT id, checksum, status "
        "FROM s1000d_revisions ORDER BY id"
    ).fetchall()

    assert before == after

    assert hashlib.sha256(
        get_revision_xml(connection, first)
    ).digest() == hashlib.sha256(data).digest()
