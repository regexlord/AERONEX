
from backend.database.provider import sqlite3
import pytest

from fastapi import HTTPException
from backend.documents.validation import (
    validate_code,
    validate_hierarchy,
    get_depth,
    get_parent,
    get_ancestors,
    get_document_id
)


@pytest.fixture
def connection():
    c = sqlite3.connect(":memory:")

    c.execute("""
        CREATE TABLE records (
            id INTEGER PRIMARY KEY,
            code TEXT,
            kind TEXT
        )
    """)

    c.executemany(
        "INSERT INTO records(code, kind) VALUES (?, ?)",
        [
            ("AX", "topic"),
            ("AX-01", "topic"),
            ("AX-01-02", "topic"),
            ("AX-01-02", "document")
        ]
    )

    yield c
    c.close()


def test_dynamic_root():
    assert validate_code("CUSTOM") == "CUSTOM"


def test_code_normalization():
    assert validate_code("ax-01") == "AX-01"


def test_ten_layers():
    code = "AX-" + "-".join(["01"] * 9)
    assert get_depth(code) == 10


def test_eleven_layers_rejected():
    code = "AX-" + "-".join(["01"] * 10)

    with pytest.raises(HTTPException) as error:
        validate_code(code)

    assert error.value.status_code == 400


def test_invalid_code():
    with pytest.raises(HTTPException):
        validate_code("AX--01")


def test_parent_code():
    assert get_parent("AX-01-02") == "AX-01"


def test_root_parent():
    assert get_parent("AX") is None


def test_ancestors():
    assert get_ancestors("AX-01-02") == [
        "AX", "AX-01"
    ]


def test_duplicate_topic(connection):
    with pytest.raises(HTTPException) as error:
        validate_hierarchy(connection, "AX-01", "topic")

    assert error.value.status_code == 409


def test_missing_parent(connection):
    with pytest.raises(HTTPException) as error:
        validate_hierarchy(connection, "AX-99-01", "topic")

    assert error.value.status_code == 400


def test_valid_child(connection):
    assert validate_hierarchy(
        connection, "AX-01-03", "topic"
    ) == "AX-01-03"


def test_multiple_documents(connection):
    assert validate_hierarchy(
        connection, "AX-01-02", "document"
    ) == "AX-01-02"


def test_document_without_topic(connection):
    with pytest.raises(HTTPException):
        validate_hierarchy(
            connection, "AX-99", "document"
        )


def test_document_identity():
    assert get_document_id(
        125, "document"
    ) == "DOC-000125"


def test_catalog_identity():
    assert get_document_id(
        126, "catalog"
    ) == "CAT-000126"


def test_image_identity():
    assert get_document_id(
        127, "image"
    ) == "IMG-000127"
