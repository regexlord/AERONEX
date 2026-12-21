
import pytest

from backend.s1000d.secure_xml import (
    parse_secure_xml,
    SecureXMLError,
    MAX_XML_SIZE
)


def test_normal_xml():

    root, metadata = parse_secure_xml(
        b"<dmodule><title>Test</title></dmodule>"
    )

    assert root.tag == "dmodule"
    assert metadata["entities"] == []


def test_empty_doctype():

    root, metadata = parse_secure_xml(
        b"<!DOCTYPE dmodule><dmodule/>"
    )

    assert root.tag == "dmodule"


@pytest.mark.parametrize(
    "extension",
    ["cgm", "jpg", "jpeg", "png", "gif"]
)
def test_valid_icn(extension):

    data = f'''
    <!DOCTYPE dmodule [
        <!NOTATION {extension} SYSTEM "{extension}">
        <!ENTITY ICN-TEST-001-01
        SYSTEM "ICN-TEST-001-01.{extension}"
        NDATA {extension}>
    ]>
    <dmodule/>
    '''.strip().encode()

    root, metadata = parse_secure_xml(data)

    assert root.tag == "dmodule"
    assert len(metadata["entities"]) == 1

    entity = metadata["entities"][0]

    assert entity["icn"] == "ICN-TEST-001-01"
    assert entity["notation"] == extension


@pytest.mark.security
@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"<dmodule>",
        b"<a/><b/>",
        b'<!DOCTYPE a SYSTEM "external.dtd"><a/>',
        b'<!DOCTYPE a SYSTEM "https://example.invalid/a.dtd"><a/>',
        b'<!DOCTYPE a [<!ENTITY x "test">]><a>&x;</a>',
        b'<!DOCTYPE a [<!ENTITY x SYSTEM "file:///test.txt">]><a>&x;</a>',
        b'<!DOCTYPE a [<!ENTITY % x SYSTEM "external.dtd">%x;]><a/>',
        b'<!DOCTYPE a [<!ENTITY % x "test">]><a/>',
        b'<!DOCTYPE a [<!ELEMENT a ANY>]><a/>',
        b'<!DOCTYPE a [<!ATTLIST a x CDATA "test">]><a/>',
        b'<!DOCTYPE a [<!ENTITY x "123"><!ENTITY y "&x;&x;">]><a>&y;</a>',
        b'<!DOCTYPE a [<!NOTATION exe SYSTEM "exe">]><a/>',
        b'<a>&undefined;</a>',
    ],
    ids=[
        "empty",
        "malformed",
        "multiple_roots",
        "external_dtd",
        "remote_dtd",
        "internal_entity",
        "external_parsed_entity",
        "external_parameter_entity",
        "internal_parameter_entity",
        "element_declaration",
        "attribute_declaration",
        "entity_expansion",
        "unsupported_notation",
        "undefined_entity"
    ]
)
def test_rejected_xml(data):

    with pytest.raises(SecureXMLError):
        parse_secure_xml(data)


@pytest.mark.security
@pytest.mark.parametrize(
    "filename",
    [
        "../ICN-TEST-001-01.cgm",
        "C:/ICN-TEST-001-01.cgm",
        "file:///ICN-TEST-001-01.cgm",
        "https://example.invalid/ICN-TEST-001-01.cgm",
        "other.cgm",
        "ICN-TEST-001-01.exe",
        "ICN-TEST-001-01.png",
        "%2e%2e/ICN-TEST-001-01.cgm"
    ]
)
def test_invalid_media_path(filename):

    data = f'''
    <!DOCTYPE dmodule [
        <!NOTATION cgm SYSTEM "cgm">
        <!ENTITY ICN-TEST-001-01
        SYSTEM "{filename}" NDATA cgm>
    ]>
    <dmodule/>
    '''.strip().encode()

    with pytest.raises(SecureXMLError):
        parse_secure_xml(data)


@pytest.mark.security
def test_invalid_input_type():

    with pytest.raises(SecureXMLError):
        parse_secure_xml("<dmodule/>")


@pytest.mark.security
def test_size_limit():

    data = b" " * (MAX_XML_SIZE + 1)

    with pytest.raises(SecureXMLError):
        parse_secure_xml(data)


@pytest.mark.security
def test_undeclared_notation():

    data = b'''
    <!DOCTYPE dmodule [
        <!ENTITY ICN-TEST-001-01
        SYSTEM "ICN-TEST-001-01.cgm"
        NDATA cgm>
    ]>
    <dmodule/>
    '''.strip()

    with pytest.raises(SecureXMLError):
        parse_secure_xml(data)


def test_builtin_xml_entities():

    root, metadata = parse_secure_xml(
        b"<title>A &amp; B</title>"
    )

    assert root.text == "A & B"
