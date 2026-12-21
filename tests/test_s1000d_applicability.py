
import pytest

from xml.etree.ElementTree import fromstring

from backend.s1000d.applicability import (
    ApplicabilityError,
    ApplicabilityResult as R,
    evaluate_applicability,
    evaluate_data_module,
    evaluate_revision,
    normalize_configuration,
)


def assertion(value="TB2", identifier="platform", kind="prodattr"):
    return (
        f'<assert applicPropertyType="{kind}" '
        f'applicPropertyIdent="{identifier}" '
        f'applicPropertyValues="{value}"/>'
    )


def evaluate(expression, configuration):
    return evaluate_applicability(
        fromstring("<applic>" + expression + "</applic>"),
        configuration
    )


def document(expression):
    return (
        "<dmodule><identAndStatusSection><dmStatus>"
        "<applic>" + expression + "</applic>"
        "</dmStatus></identAndStatusSection></dmodule>"
    ).encode()


@pytest.mark.parametrize("actual,expected", [
    ("TB2", R.APPLICABLE),
    ("AKINCI", R.NOT_APPLICABLE),
    (["TB2", "AKINCI"], R.UNKNOWN),
    (["TB2"], R.APPLICABLE),
    ("tb2", R.NOT_APPLICABLE),
])
def test_exact_match(actual, expected):
    assert evaluate(
        assertion(), {("prodattr", "platform"): actual}
    ) is expected


@pytest.mark.parametrize("expression", [
    assertion("001~100"),
    assertion(kind="unsupported"),
    '<unsupported/>',
    '<evaluate andOr="xor"/>',
    '<displayText><simplePara>All</simplePara></displayText>',
    '',
    assertion() + assertion(),
    '<assert applicPropertyType="prodattr"/>',
])
def test_unsupported_or_missing(expression):
    assert evaluate(
        expression, {("prodattr", "platform"): "TB2"}
    ) is R.UNKNOWN


def test_missing_property():
    assert evaluate(assertion(), {}) is R.UNKNOWN


def test_property_type_isolation():
    assert evaluate(
        assertion(), {("condition", "platform"): "TB2"}
    ) is R.UNKNOWN


def test_discrete_alternatives():
    assert evaluate(
        assertion("TB2|TB3"),
        {("prodattr", "platform"): "TB3"}
    ) is R.APPLICABLE


@pytest.mark.parametrize("operator,actual,expected", [
    ("and", "TB2", R.UNKNOWN),
    ("and", "AKINCI", R.NOT_APPLICABLE),
    ("or", "TB2", R.APPLICABLE),
    ("or", "AKINCI", R.UNKNOWN),
])
def test_three_valued_logic(operator, actual, expected):
    expression = (
        f'<evaluate andOr="{operator}">'
        + assertion()
        + assertion("A", "variant")
        + "</evaluate>"
    )

    assert evaluate(
        expression, {("prodattr", "platform"): actual}
    ) is expected


@pytest.mark.parametrize("configuration", [
    None,
    [],
    {"platform": "TB2"},
    {("invalid", "platform"): "TB2"},
    {("prodattr", "platform"): []},
    {("prodattr", "platform"): 123},
    {("prodattr", "platform"): " TB2"},
])
def test_invalid_configuration(configuration):
    with pytest.raises(ApplicabilityError):
        normalize_configuration(configuration)


def test_complexity_limit():
    expression = assertion()

    for _ in range(40):
        expression = (
            '<evaluate andOr="and">'
            + expression
            + '</evaluate>'
        )

    with pytest.raises(ApplicabilityError):
        evaluate(expression, {})


def test_xml_integration():
    assert evaluate_data_module(
        document(assertion()),
        {("prodattr", "platform"): "TB2"}
    ) is R.APPLICABLE


def test_missing_document_applicability():
    assert evaluate_data_module(
        b"<dmodule/>", {}
    ) is R.UNKNOWN


def test_revision_repository_integration(monkeypatch):
    from backend.s1000d import repository

    marker = object()

    def get_xml(connection, revision_id):
        assert connection is marker
        assert revision_id == "revision-1"
        return document(assertion())

    monkeypatch.setattr(repository, "get_revision_xml", get_xml)

    assert evaluate_revision(
        marker,
        "revision-1",
        {("prodattr", "platform"): "TB2"}
    ) is R.APPLICABLE


def test_repository_failure_propagates(monkeypatch):
    from backend.s1000d import repository

    def fail(*args):
        raise repository.RepositoryError("Checksum mismatch")

    monkeypatch.setattr(repository, "get_revision_xml", fail)

    with pytest.raises(repository.RepositoryError):
        evaluate_revision(object(), "revision-1", {})
