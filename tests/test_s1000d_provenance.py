
import hashlib
import pytest

from backend.s1000d import schema_registry

from backend.s1000d.xsd_validator import (
    validate_xsd,
    XSDValidationError
)

from backend.s1000d.fingerprinting import (
    fingerprint_schema
)


MAIN = b"""
<xs:schema
 xmlns:xs="http://www.w3.org/2001/XMLSchema">

 <xs:include schemaLocation="types.xsd"/>

 <xs:element name="dmodule" type="moduleType"/>

</xs:schema>
"""


TYPES = b"""
<xs:schema
 xmlns:xs="http://www.w3.org/2001/XMLSchema">

 <xs:simpleType name="moduleType">
  <xs:restriction base="xs:string"/>
 </xs:simpleType>

</xs:schema>
"""


XML = b"<dmodule>AERONEX</dmodule>"


@pytest.fixture
def registry(tmp_path, monkeypatch):

    root = tmp_path / "schemas"
    directory = root / "issue_5_0"

    directory.mkdir(parents=True)

    (directory / "main.xsd").write_bytes(MAIN)
    (directory / "types.xsd").write_bytes(TYPES)

    monkeypatch.setattr(
        schema_registry,
        "SCHEMA_ROOT",
        root
    )

    return directory


def validate():

    return validate_xsd(
        XML, "5.0", "main.xsd"
    )


def test_validation_passed(registry):

    assert validate()["valid"] is True


def test_document_checksum(registry):

    result = validate()["provenance"]

    assert result["document_checksum"] == (
        hashlib.sha256(XML).hexdigest()
    )


def test_main_schema_checksum(registry):

    result = validate()["provenance"]

    assert result["schema_checksum"] == (
        hashlib.sha256(MAIN).hexdigest()
    )


def test_dependency_count(registry):

    result = validate()["provenance"]

    assert result["dependency_count"] == 1


def test_dependency_name(registry):

    result = validate()["provenance"]

    assert result["schema_dependencies"][0]["path"] == (
        "types.xsd"
    )


def test_dependency_checksum(registry):

    result = validate()["provenance"]

    assert result["schema_dependencies"][0]["sha256"] == (
        hashlib.sha256(TYPES).hexdigest()
    )


def test_bundle_checksum(registry):

    result = validate()["provenance"]

    expected = fingerprint_schema(
        "5.0", "main.xsd"
    )

    assert result["schema_bundle_checksum"] == (
        expected["schema_bundle_checksum"]
    )


def test_engine_version(registry):

    result = validate()["provenance"]

    assert result["engine_version"] == "2.0.0"


def test_runtime_versions(registry):

    result = validate()["provenance"]

    assert result["lxml_version"]
    assert result["libxml_version"]


def test_repeatability(registry):

    assert validate()["provenance"] == (
        validate()["provenance"]
    )


def test_invalid_document_provenance(registry):

    result = validate_xsd(
        b"<invalid/>",
        "5.0",
        "main.xsd"
    )

    assert result["valid"] is False
    assert result["errors"]
    assert result["provenance"]["document_checksum"]


def test_changed_dependency(registry):

    before = validate()["provenance"]

    (registry / "types.xsd").write_bytes(
        TYPES + b"\n"
    )

    after = validate()["provenance"]

    assert before["dependency_checksum"] != (
        after["dependency_checksum"]
    )

    assert before["schema_bundle_checksum"] != (
        after["schema_bundle_checksum"]
    )


def test_changed_document(registry):

    before = validate()["provenance"]

    after = validate_xsd(
        b"<dmodule>Updated</dmodule>",
        "5.0",
        "main.xsd"
    )["provenance"]

    assert before["document_checksum"] != (
        after["document_checksum"]
    )

    assert before["schema_bundle_checksum"] == (
        after["schema_bundle_checksum"]
    )


def test_missing_dependency(registry):

    (registry / "types.xsd").unlink()

    with pytest.raises(XSDValidationError):
        validate()
