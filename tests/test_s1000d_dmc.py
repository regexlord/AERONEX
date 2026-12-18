import pytest

from backend.s1000d.dmc import (
    parse_dmc,
    build_dmc,
    normalize_dmc,
    is_valid_dmc,
    DMCError
)

from backend.s1000d.models import DataModuleIdentity

from backend.s1000d.validation import (
    validate_identity,
    validate_issue_number,
    validate_in_work,
    validate_language,
    validate_country
)


EXAMPLE = "DMC-AERONEX-A-24-10-00-00A-040A-A"


def test_parse_dmc():
    assert parse_dmc(EXAMPLE).model_ident == "AERONEX"


def test_build_dmc():
    assert build_dmc(parse_dmc(EXAMPLE)) == EXAMPLE


def test_normalize_dmc():
    assert normalize_dmc(EXAMPLE.lower()) == EXAMPLE


def test_valid_dmc():
    assert is_valid_dmc(EXAMPLE)


def test_invalid_dmc():
    assert not is_valid_dmc("DEMO-01-20")


def test_empty_dmc():
    with pytest.raises(DMCError):
        parse_dmc("")


def test_invalid_characters():
    assert not is_valid_dmc(EXAMPLE + "!")


def test_invalid_type():
    assert not is_valid_dmc(None)


def test_issue_number():
    assert validate_issue_number("001") == "001"


def test_invalid_issue():
    with pytest.raises(ValueError):
        validate_issue_number("1")


def test_in_work():
    assert validate_in_work("00") == "00"


def test_invalid_in_work():
    with pytest.raises(ValueError):
        validate_in_work("001")


def test_language():
    assert validate_language("EN") == "en"


def test_country():
    assert validate_country("us") == "US"


def test_identity():
    identity = DataModuleIdentity(
        dmc=parse_dmc(EXAMPLE),
        issue_number="001",
        in_work="00",
        language="en",
        country="US"
    )

    assert validate_identity(identity)
