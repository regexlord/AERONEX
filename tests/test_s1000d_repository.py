
from backend.database.provider import sqlite3
import pytest

from pathlib import Path
from contextlib import closing

from backend.database.db import db
from backend.s1000d.repository import (
    store_data_module,
    list_modules,
    list_revisions,
    get_revision_xml,
    RepositoryError,
    RevisionConflictError
)


@pytest.fixture
def connection(fresh_s1000d_v5_connection):

    c = fresh_s1000d_v5_connection

    for table in (
        "s1000d_modules",
        "s1000d_revisions",
        "s1000d_validation"
    ):
        assert c.execute(
            "SELECT COUNT(*) FROM " + table
        ).fetchone()[0] == 0

    yield c


@pytest.fixture
def sample():
    return (
        Path(__file__).parent
        / "fixtures"
        / "s1000d"
        / "sample_dm.xml"
    ).read_bytes()


def test_first_import(connection, sample):

    result = store_data_module(connection, sample)

    assert result["result"] == "created"
    assert result["status"] == "draft"


def test_duplicate_import(connection, sample):

    first = store_data_module(connection, sample)
    second = store_data_module(connection, sample)

    assert second["result"] == "duplicate"
    assert first["revision_id"] == second["revision_id"]


def test_revision_conflict(connection, sample):

    first = store_data_module(connection, sample)

    changed = sample + b"\n"

    with pytest.raises(RevisionConflictError):
        store_data_module(connection, changed)

    assert get_revision_xml(
        connection, first["revision_id"]
    ) == sample

    assert len(list_revisions(
        connection, first["module_id"]
    )) == 1


def test_new_revision(connection, sample):

    first = store_data_module(connection, sample)

    changed = sample.replace(
        b'issueNumber="001"',
        b'issueNumber="002"'
    )

    assert changed != sample

    second = store_data_module(connection, changed)

    assert first["module_id"] == second["module_id"]
    assert first["revision_id"] != second["revision_id"]


def test_language_revision(connection, sample):

    first = store_data_module(connection, sample)

    changed = sample.replace(
        b'languageIsoCode="en"',
        b'languageIsoCode="tr"'
    ).replace(
        b'countryIsoCode="US"',
        b'countryIsoCode="TR"'
    )

    assert changed != sample

    second = store_data_module(connection, changed)

    assert first["module_id"] == second["module_id"]
    assert first["revision_id"] != second["revision_id"]


def test_original_xml(connection, sample):

    result = store_data_module(connection, sample)

    assert get_revision_xml(
        connection, result["revision_id"]
    ) == sample


def test_module_listing(connection, sample):

    store_data_module(connection, sample)

    modules = list_modules(connection)

    assert len(modules) == 1
    assert modules[0]["revision_count"] == 1


def test_revision_listing(connection, sample):

    result = store_data_module(connection, sample)

    revisions = list_revisions(
        connection, result["module_id"]
    )

    assert len(revisions) == 1
    assert revisions[0]["issue_number"] == "001"


def test_default_draft(connection, sample):

    result = store_data_module(connection, sample)

    revisions = list_revisions(
        connection, result["module_id"]
    )

    assert revisions[0]["status"] == "draft"


@pytest.mark.security
def test_checksum_mismatch(connection, sample):

    result = store_data_module(connection, sample)

    connection.execute(
        "UPDATE s1000d_revisions "
        "SET xml_content=? WHERE id=?",
        (b"<tampered/>", result["revision_id"])
    )

    connection.commit()

    with pytest.raises(RepositoryError):
        get_revision_xml(
            connection, result["revision_id"]
        )


def test_missing_revision(connection):

    with pytest.raises(RepositoryError):
        get_revision_xml(connection, "missing-id")


@pytest.mark.security
def test_foreign_key_integrity(connection, sample):

    store_data_module(connection, sample)

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()
