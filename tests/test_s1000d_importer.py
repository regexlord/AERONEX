
import hashlib
import pytest

from pathlib import Path

from backend.s1000d.importer import (
    import_data_module,
    parse_xml,
    ImportValidationError,
    MAX_XML_SIZE
)


SAMPLE = (
    Path(__file__).parent
    / "fixtures"
    / "s1000d"
    / "sample_dm.xml"
).read_bytes()


def test_valid_import():

    result = import_data_module(SAMPLE)

    assert result["dmc"] == (
        "DMC-AERONEX-A-24-10-00-00A-040A-A"
    )

    assert result["title"] == "Electrical Power System"


def test_module_identifier():

    result = import_data_module(SAMPLE)

    assert result["module_identifier"] == (
        "DMC-AERONEX-A-24-10-00-00A-040A-A"
        "_001-00_en-US"
    )


def test_sha256():

    result = import_data_module(SAMPLE)

    assert result["sha256"] == (
        hashlib.sha256(SAMPLE).hexdigest()
    )


def test_file_size():

    assert import_data_module(SAMPLE)["file_size"] == len(SAMPLE)


@pytest.mark.parametrize("data", [
    b"",
    b"<dmodule>",
    b'<!DOCTYPE dmodule SYSTEM "external.dtd"><dmodule/>',
    b'<!DOCTYPE x [<!ENTITY a "test">]><x>&a;</x>',
    b'<!DOCTYPE x [<!ENTITY a SYSTEM "file:///test">]><x>&a;</x>'
])
def test_unsafe_xml(data):

    with pytest.raises(ImportValidationError):
        parse_xml(data)


def test_oversized_xml():

    with pytest.raises(ImportValidationError):
        parse_xml(b"x" * (MAX_XML_SIZE + 1))


def test_invalid_root():

    with pytest.raises(ImportValidationError):
        import_data_module(b"<document/>")


@pytest.mark.parametrize("old,new", [
    (b'modelIdentCode="AERONEX"', b'modelIdentCode="!"'),
    (b'issueNumber="001"', b'issueNumber="ABC"'),
    (b'inWork="00"', b'inWork="XYZ"'),
    (b'languageIsoCode="en"', b'languageIsoCode="123"'),
    (b'countryIsoCode="US"', b'countryIsoCode="123"'),
    (b'itemLocationCode="A"', b'itemLocationCode=""'),
    (b'infoCode="040"', b'infoCode="AB!"')
])
def test_invalid_metadata(old, new):

    modified = SAMPLE.replace(old, new)

    assert modified != SAMPLE

    with pytest.raises(ImportValidationError):
        import_data_module(modified)



def test_safe_empty_doctype():

    root = parse_xml(
        b"<!DOCTYPE dmodule><dmodule/>"
    )

    assert root.tag == "dmodule"


def test_safe_icn_declaration():

    data = b"""
    <!DOCTYPE dmodule [
        <!NOTATION cgm SYSTEM "cgm">
        <!ENTITY ICN-TEST-001-01
        SYSTEM "ICN-TEST-001-01.cgm" NDATA cgm>
    ]>
    <dmodule>
        <graphic infoEntityIdent="ICN-TEST-001-01"/>
    </dmodule>
    """

    root = parse_xml(data)

    assert root.find("graphic").get(
        "infoEntityIdent"
    ) == "ICN-TEST-001-01"


def test_importer_icn_metadata():

    import re

    declaration = b"""
    <!DOCTYPE dmodule [
        <!NOTATION cgm SYSTEM "cgm">
        <!ENTITY ICN-TEST-001-01
        SYSTEM "ICN-TEST-001-01.cgm" NDATA cgm>
    ]>
    """

    match = re.search(rb"<dmodule\b", SAMPLE)

    assert match is not None

    data = (
        SAMPLE[:match.start()]
        + declaration
        + SAMPLE[match.start():]
    )

    result = import_data_module(data)

    assert len(result["icn_entities"]) == 1

    assert result["icn_entities"][0]["icn"] == (
        "ICN-TEST-001-01"
    )

    assert result["sha256"] == (
        hashlib.sha256(data).hexdigest()
    )

    assert result["file_size"] == len(data)

