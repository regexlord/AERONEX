import pytest

from backend.s1000d import schema_registry
from backend.s1000d.xsd_validator import (
    validate_xsd,
    XSDValidationError
)
from backend.s1000d.schema_registry import (
    SchemaRegistryError,
    resolve_schema,
    registry_status
)


TEST_XSD = b'''
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
    <xs:element name="dmodule">
        <xs:complexType>
            <xs:sequence>
                <xs:element name="title" type="xs:string"/>
                <xs:element name="revision" type="xs:positiveInteger"/>
            </xs:sequence>
        </xs:complexType>
    </xs:element>
</xs:schema>
'''

VALID_XML = b'''
<dmodule>
    <title>Electrical Power System</title>
    <revision>1</revision>
</dmodule>
'''


@pytest.fixture
def registry(tmp_path, monkeypatch):
    root = tmp_path / "schemas"
    directory = root / "issue_5_0"
    directory.mkdir(parents=True)

    monkeypatch.setattr(
        schema_registry,
        "SCHEMA_ROOT",
        root
    )

    (directory / "test.xsd").write_bytes(TEST_XSD)

    return directory


def test_valid_xml(registry):
    result = validate_xsd(
        VALID_XML, "5.0", "test.xsd"
    )

    assert result["valid"] is True
    assert result["result"] == "passed"
    assert result["errors"] == []


def test_missing_element(registry):
    result = validate_xsd(
        b"<dmodule><title>Test</title></dmodule>",
        "5.0", "test.xsd"
    )

    assert result["valid"] is False
    assert result["result"] == "failed"
    assert result["errors"]


def test_invalid_data_type(registry):
    result = validate_xsd(
        b"<dmodule><title>Test</title>"
        b"<revision>ABC</revision></dmodule>",
        "5.0", "test.xsd"
    )

    assert result["valid"] is False


def test_invalid_root(registry):
    result = validate_xsd(
        b"<invalid/>", "5.0", "test.xsd"
    )

    assert result["valid"] is False


def test_error_details(registry):
    result = validate_xsd(
        b"<dmodule/>", "5.0", "test.xsd"
    )

    error = result["errors"][0]

    assert "line" in error
    assert "column" in error
    assert "level" in error
    assert "message" in error


@pytest.mark.parametrize("data", [
    b"",
    b"<dmodule>",
    b"Not XML",
    "XML string",
    None,
    b" " * (20 * 1024 * 1024 + 1)
], ids=[
    "empty_xml",
    "malformed_xml",
    "plain_text",
    "string_input",
    "none_input",
    "oversized_xml"
])
def test_invalid_input(registry, data):
    with pytest.raises(XSDValidationError):
        validate_xsd(data, "5.0", "test.xsd")


@pytest.mark.security
def test_external_dtd_blocked(registry):
    data = b'<!DOCTYPE dmodule SYSTEM "external.dtd"><dmodule/>'

    with pytest.raises(XSDValidationError):
        validate_xsd(data, "5.0", "test.xsd")


@pytest.mark.security
def test_entity_blocked(registry):
    data = b'''
    <!DOCTYPE dmodule [
        <!ENTITY test "unsafe">
    ]>
    <dmodule>&test;</dmodule>
    '''

    with pytest.raises(XSDValidationError):
        validate_xsd(data, "5.0", "test.xsd")


@pytest.mark.security
def test_external_entity_blocked(registry):
    data = b'''
    <!DOCTYPE dmodule [
        <!ENTITY test SYSTEM "file:///test.txt">
    ]>
    <dmodule>&test;</dmodule>
    '''

    with pytest.raises(XSDValidationError):
        validate_xsd(data, "5.0", "test.xsd")


def test_missing_schema(registry):
    with pytest.raises(SchemaRegistryError):
        validate_xsd(
            VALID_XML, "5.0", "missing.xsd"
        )


def test_unsupported_issue(registry):
    with pytest.raises(SchemaRegistryError):
        resolve_schema("99.0", "test.xsd")


@pytest.mark.security
@pytest.mark.parametrize("name", [
    "../test.xsd",
    "../../test.xsd",
    "folder/test.xsd",
    "test.xml",
    "C:/test.xsd"
])
def test_invalid_schema_path(registry, name):
    with pytest.raises(SchemaRegistryError):
        resolve_schema("5.0", name)


def test_registry_count(registry):
    status = registry_status()

    assert status["5.0"]["schema_count"] == 1
    assert status["4.1"]["schema_count"] == 0


def test_broken_schema(registry):
    (registry / "broken.xsd").write_bytes(
        b"<invalid>"
    )

    with pytest.raises(XSDValidationError):
        validate_xsd(
            VALID_XML, "5.0", "broken.xsd"
        )


def test_local_schema_include(registry):
    (registry / "types.xsd").write_bytes(b'''
    <xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
        <xs:simpleType name="TitleType">
            <xs:restriction base="xs:string"/>
        </xs:simpleType>
    </xs:schema>
    ''')

    (registry / "include.xsd").write_bytes(b'''
    <xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
        <xs:include schemaLocation="types.xsd"/>
        <xs:element name="title" type="TitleType"/>
    </xs:schema>
    ''')

    result = validate_xsd(
        b"<title>Test</title>",
        "5.0", "include.xsd"
    )

    assert result["valid"] is True


@pytest.mark.security
def test_external_schema_blocked(registry):
    (registry / "remote.xsd").write_bytes(b'''
    <xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
        <xs:include schemaLocation="https://example.invalid/test.xsd"/>
    </xs:schema>
    ''')

    with pytest.raises(XSDValidationError):
        validate_xsd(
            VALID_XML, "5.0", "remote.xsd"
        )


@pytest.mark.security
def test_schema_escape_blocked(registry):
    (registry.parent / "outside.xsd").write_bytes(
        TEST_XSD
    )

    (registry / "escape.xsd").write_bytes(b'''
    <xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
        <xs:include schemaLocation="../outside.xsd"/>
    </xs:schema>
    ''')

    with pytest.raises(XSDValidationError):
        validate_xsd(
            VALID_XML, "5.0", "escape.xsd"
        )



def test_safe_doctype_valid_document(registry):

    data = (
        b"<!DOCTYPE dmodule>"
        + VALID_XML
    )

    result = validate_xsd(
        data, "5.0", "test.xsd"
    )

    assert result["valid"] is True


def test_safe_doctype_invalid_document(registry):

    data = b"<!DOCTYPE dmodule><dmodule/>"

    result = validate_xsd(
        data, "5.0", "test.xsd"
    )

    assert result["valid"] is False
    assert result["errors"]


@pytest.mark.security
def test_schema_doctype_still_blocked(registry):

    data = (
        b"<!DOCTYPE xs:schema>"
        + TEST_XSD
    )

    (registry / "unsafe.xsd").write_bytes(data)

    with pytest.raises(XSDValidationError):
        validate_xsd(
            VALID_XML, "5.0", "unsafe.xsd"
        )


def test_xsd_with_safe_icn(registry):

    declaration = b"""
    <!DOCTYPE dmodule [
        <!NOTATION cgm SYSTEM "cgm">
        <!ENTITY ICN-TEST-001-01
        SYSTEM "ICN-TEST-001-01.cgm" NDATA cgm>
    ]>
    """

    result = validate_xsd(
        declaration + VALID_XML,
        "5.0",
        "test.xsd"
    )

    assert result["valid"] is True

