
import pytest

from dataclasses import replace
from pathlib import Path

from backend.s1000d.dmc import (
    parse_dmc,
    build_dmc,
    normalize_dmc,
    is_valid_dmc,
    DMCError
)

from backend.s1000d.importer import (
    import_data_module,
    ImportValidationError
)


BASE = "DMC-AERONEX-A-24-10-00-00A-040A-A"

SAMPLE = (
    Path(__file__).parent
    / "fixtures"
    / "s1000d"
    / "sample_dm.xml"
).read_bytes()


@pytest.mark.parametrize("value", [
    BASE,
    "DMC-S1000DBIKE-AAA-D00-00-00-00AA-0A3A-D",
    "DMC-S1000DBIKE-AAA-D00-00-00-00AA-200A-T-T36D",
    "DMC-S1000DBIKE-AAA-D00-00-00-00AA-952A-T-H31A",
    "DMC-AERONEX-A-24-10-0000-00A-040A-A",
    "DMC-AERONEX-A-24-10-00-A1A-040A-A",
    "DMC-AERONEX-A-24-10-00-00A-ABC1-A",
    "DMC-AERONEX-A-24-10-00-00A-040A-B",
    "DMC-AERONEX-A-24-10-00-00A-040A-C",
    "DMC-AERONEX-A-24-10-00-00A-040A-D",
    "DMC-AERONEX-A-24-10-00-00A-040A-T"
])
def test_valid_roundtrip(value):

    parsed = parse_dmc(value)

    assert build_dmc(parsed) == value
    assert normalize_dmc(value.lower()) == value


@pytest.mark.parametrize("value", [
    "DMC-AERONEX-A-24-10-000-00A-040A-A",
    "DMC-AERONEX-A-24-10-00-00A-040A-Z",
    "DMC-AERONEX-A-24-10-00-00A-040A-T-T36",
    "DMC-AERONEX-A-24-10-00-00A-040A-T-X36D",
    "DMC-AERONEX-A-24-10-00-00A-040A-T-T36Z",
    "DMC-AERONEX-A-24-10-00-00A-040A-T-|36D",
    "DMC-AERONEX-A-24-10-00-00A-04!A-A",
    "DMC-AERONEX-A-24-10-00-00A-040A-T-D",
    "DMC-AERONEX-A-24-10-00-00A-040A-T-T366D",
    "DMC-AERONEX-A-24-10-00-00A-040A-T-T36D-X",
    "DMC-AERONEX-A-24-10-00-00A-040A-\u0131"
])
def test_invalid_dmc(value):

    assert not is_valid_dmc(value)


def test_learning_fields():

    code = parse_dmc(BASE + "-T36D")

    assert code.learn_code == "T36"
    assert code.learn_event_code == "D"


def test_default_learning_fields():

    code = parse_dmc(BASE)

    assert code.learn_code == ""
    assert code.learn_event_code == ""


@pytest.mark.parametrize("fields", [
    {"learn_code": "T36"},
    {"learn_event_code": "D"},
    {"learn_code": "X36", "learn_event_code": "D"},
    {"learn_code": "T36", "learn_event_code": "Z"}
])
def test_invalid_learning_fields(fields):

    code = replace(parse_dmc(BASE), **fields)

    with pytest.raises(DMCError):
        build_dmc(code)


def test_import_alphanumeric_info_code():

    data = SAMPLE.replace(
        b'infoCode="040"',
        b'infoCode="0A3"'
    )

    assert data != SAMPLE

    result = import_data_module(data)

    assert result["dmc"] == BASE.replace(
        "040A", "0A3A"
    )


def test_import_learning_code():

    data = SAMPLE.replace(
        b'itemLocationCode="A"',
        b'itemLocationCode="T" '
        b'learnCode="T36" learnEventCode="D"'
    )

    assert data != SAMPLE

    result = import_data_module(data)

    assert result["dmc"] == (
        BASE[:-1] + "T-T36D"
    )


@pytest.mark.parametrize("attributes", [
    b'learnCode="T36"',
    b'learnEventCode="D"',
    b'learnCode="" learnEventCode="D"'
])
def test_import_incomplete_learning_code(attributes):

    data = SAMPLE.replace(
        b'itemLocationCode="A"',
        b'itemLocationCode="T" ' + attributes
    )

    assert data != SAMPLE

    with pytest.raises(ImportValidationError):
        import_data_module(data)
