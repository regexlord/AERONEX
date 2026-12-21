
import pytest

from backend.s1000d.secure_xml import (
    parse_secure_xml,
    SecureXMLError
)


@pytest.mark.security
@pytest.mark.parametrize(
    "encoding",
    ["utf-8", "utf-16", "utf-16-le", "utf-16-be"]
)
def test_encoded_external_dtd(encoding):

    xml = (
        '<!DOCTYPE dmodule SYSTEM "external.dtd">'
        '<dmodule/>'
    )

    with pytest.raises(SecureXMLError):
        parse_secure_xml(xml.encode(encoding))


@pytest.mark.security
@pytest.mark.parametrize(
    "filename",
    [
        r"\\server\share\ICN-TEST-001-01.cgm",
        "//server/share/ICN-TEST-001-01.cgm",
        r"..\ICN-TEST-001-01.cgm",
        "C:ICN-TEST-001-01.cgm",
        "ICN-TEST-001-01.cgm:stream",
        "ICN-TEST-001-01.cgm.exe",
        "ICN-TEST-001-01.cgm?download=1",
        "ICN-TEST-001-01.cgm#fragment",
        "ICN-TEST-001-01.cgm ",
        "ICN-TEST-001-01.cgm%00"
    ]
)
def test_unsafe_media_identifiers(filename):

    xml = f'''
    <!DOCTYPE dmodule [
        <!NOTATION cgm SYSTEM "cgm">
        <!ENTITY ICN-TEST-001-01
        SYSTEM "{filename}" NDATA cgm>
    ]>
    <dmodule/>
    '''.strip()

    with pytest.raises(SecureXMLError):
        parse_secure_xml(xml.encode())


@pytest.mark.security
def test_unparsed_entity_cannot_be_expanded():

    xml = b'''
    <!DOCTYPE dmodule [
        <!NOTATION cgm SYSTEM "cgm">
        <!ENTITY ICN-TEST-001-01
        SYSTEM "ICN-TEST-001-01.cgm" NDATA cgm>
    ]>
    <dmodule>&ICN-TEST-001-01;</dmodule>
    '''

    with pytest.raises(SecureXMLError):
        parse_secure_xml(xml)


@pytest.mark.security
def test_media_reference_without_file_access():

    xml = b'''
    <!DOCTYPE dmodule [
        <!NOTATION cgm SYSTEM "cgm">
        <!ENTITY ICN-TEST-001-01
        SYSTEM "ICN-TEST-001-01.cgm" NDATA cgm>
    ]>
    <dmodule>
        <graphic infoEntityIdent="ICN-TEST-001-01"/>
    </dmodule>
    '''

    root, metadata = parse_secure_xml(xml)

    assert len(metadata["entities"]) == 1

    assert root.find("graphic").get(
        "infoEntityIdent"
    ) == "ICN-TEST-001-01"


@pytest.mark.security
def test_entity_count_limit():

    declarations = [
        '<!NOTATION cgm SYSTEM "cgm">'
    ]

    for index in range(1001):

        name = f"ICN-TEST-{index:04d}-01"

        declarations.append(
            f'<!ENTITY {name} '
            f'SYSTEM "{name}.cgm" NDATA cgm>'
        )

    xml = (
        "<!DOCTYPE dmodule ["
        + "\n".join(declarations)
        + "]><dmodule/>"
    )

    with pytest.raises(SecureXMLError):
        parse_secure_xml(xml.encode())


@pytest.mark.security
def test_external_public_dtd():

    xml = b'''
    <!DOCTYPE dmodule PUBLIC
    "-//TEST//DTD TEST//EN"
    "https://example.invalid/test.dtd">
    <dmodule/>
    '''

    with pytest.raises(SecureXMLError):
        parse_secure_xml(xml)


@pytest.mark.security
def test_parameter_entity_injection():

    xml = b'''
    <!DOCTYPE dmodule [
        <!ENTITY % payload "<!ELEMENT dmodule ANY>">
        %payload;
    ]>
    <dmodule/>
    '''

    with pytest.raises(SecureXMLError):
        parse_secure_xml(xml)


def test_utf8_bom():

    root, metadata = parse_secure_xml(
        b"\xef\xbb\xbf<dmodule/>"
    )

    assert root.tag == "dmodule"
    assert metadata["entities"] == []


def test_xml_comments_are_not_declarations():

    root, metadata = parse_secure_xml(
        b"<dmodule><!-- <!ENTITY x 'test'> --></dmodule>"
    )

    assert root.tag == "dmodule"
    assert metadata["entities"] == []
