
"""Conservative applicability evaluation for aircraft configurations."""

from enum import Enum
from collections.abc import Mapping

from backend.s1000d.secure_xml import parse_secure_xml


APPLICABILITY_VERSION = "1.0.0"

MAX_DEPTH = 32
MAX_NODES = 1024
MAX_VALUES = 256
MAX_TOKEN_LENGTH = 256


class ApplicabilityError(ValueError):
    pass


class ApplicabilityResult(str, Enum):
    APPLICABLE = "APPLICABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNKNOWN = "UNKNOWN"


YES = ApplicabilityResult.APPLICABLE
NO = ApplicabilityResult.NOT_APPLICABLE
UNKNOWN = ApplicabilityResult.UNKNOWN


def _token(value):
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value) > MAX_TOKEN_LENGTH
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise ApplicabilityError("Invalid applicability token")
    return value


def normalize_configuration(configuration):
    if not isinstance(configuration, Mapping):
        raise ApplicabilityError("Configuration mapping required")

    if len(configuration) > MAX_NODES:
        raise ApplicabilityError("Configuration too large")

    result = {}

    for key, values in configuration.items():
        if type(key) is not tuple or len(key) != 2:
            raise ApplicabilityError("Typed property key required")

        kind, identifier = map(_token, key)

        if kind not in {"prodattr", "condition"}:
            raise ApplicabilityError("Unsupported property type")

        if type(values) is str:
            values = (values,)

        if type(values) not in (tuple, list, set, frozenset):
            raise ApplicabilityError("Invalid property values")

        if not values or len(values) > MAX_VALUES:
            raise ApplicabilityError("Invalid property value count")

        result[(kind, identifier)] = frozenset(
            _token(value) for value in values
        )

    return result


def _name(element):
    tag = element.tag
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _combine(operator, results):
    if not results:
        return UNKNOWN

    if operator == "and":
        if NO in results:
            return NO
        if UNKNOWN in results:
            return UNKNOWN
        return YES

    if operator == "or":
        if YES in results:
            return YES
        if UNKNOWN in results:
            return UNKNOWN
        return NO

    return UNKNOWN


def _evaluate(element, configuration, depth, budget):
    budget[0] += 1

    if depth > MAX_DEPTH or budget[0] > MAX_NODES:
        raise ApplicabilityError("Applicability complexity exceeded")

    name = _name(element)

    if name == "assert":
        if len(element):
            return UNKNOWN

        allowed = {
            "applicPropertyType",
            "applicPropertyIdent",
            "applicPropertyValues",
            "id",
        }

        if set(element.attrib) - allowed:
            return UNKNOWN

        kind = element.get("applicPropertyType")
        identifier = element.get("applicPropertyIdent")
        raw = element.get("applicPropertyValues")

        if kind not in {"prodattr", "condition"}:
            return UNKNOWN

        if not identifier or not raw:
            return UNKNOWN

        # Foundation supports exact discrete values only.
        # Unsupported ranges must not be treated as literal matches.
        if "~" in raw:
            return UNKNOWN

        values = raw.split("|")

        if len(values) > MAX_VALUES:
            raise ApplicabilityError("Too many assertion values")

        try:
            expected = frozenset(_token(v) for v in values)
            identifier = _token(identifier)
        except ApplicabilityError:
            return UNKNOWN

        actual = configuration.get((kind, identifier))

        if actual is None:
            return UNKNOWN

        if actual <= expected:
            return YES

        if actual.isdisjoint(expected):
            return NO

        return UNKNOWN

    if name == "evaluate":
        operator = element.get("andOr")

        if operator not in {"and", "or"}:
            return UNKNOWN

        if set(element.attrib) - {"andOr", "id"}:
            return UNKNOWN

        return _combine(
            operator,
            [
                _evaluate(child, configuration, depth + 1, budget)
                for child in element
            ]
        )

    return UNKNOWN


def evaluate_applicability(element, configuration):
    config = normalize_configuration(configuration)

    if _name(element) != "applic":
        raise ApplicabilityError("Applicability element required")

    expressions = [
        child for child in element
        if _name(child) != "displayText"
    ]

    if len(expressions) != 1:
        return UNKNOWN

    return _evaluate(expressions[0], config, 1, [0])


def evaluate_data_module(data, configuration):
    config = normalize_configuration(configuration)

    root, _ = parse_secure_xml(data)

    if _name(root) != "dmodule":
        raise ApplicabilityError("Data module required")

    sections = [
        child for child in root
        if _name(child) == "identAndStatusSection"
    ]

    if len(sections) != 1:
        return UNKNOWN

    statuses = [
        child for child in sections[0]
        if _name(child) == "dmStatus"
    ]

    if len(statuses) != 1:
        return UNKNOWN

    rules = [
        child for child in statuses[0]
        if _name(child) == "applic"
    ]

    if len(rules) != 1:
        return UNKNOWN

    return evaluate_applicability(rules[0], config)


def evaluate_revision(connection, revision_id, configuration):
    # Internal service only. HTTP authorization belongs to the
    # session-bound service layer, not this evaluator.
    from backend.s1000d.repository import get_revision_xml

    data = get_revision_xml(connection, revision_id)

    return evaluate_data_module(data, configuration)


MAX_BATCH_REVISIONS = 500


def evaluate_revision_batch(connection, revision_ids, configuration):
    """Evaluate explicit revision IDs inside a consistent read snapshot.

    Internal service only. Callers must authorize every revision
    before exposing results through an external interface.
    """
    from backend.database.transactions import read_snapshot

    config = normalize_configuration(configuration)

    if type(revision_ids) not in (tuple, list):
        raise ApplicabilityError("Revision sequence required")

    if len(revision_ids) > MAX_BATCH_REVISIONS:
        raise ApplicabilityError("Revision batch too large")

    ids = tuple(_token(value) for value in revision_ids)

    if len(set(ids)) != len(ids):
        raise ApplicabilityError("Duplicate revision identifiers")

    with read_snapshot(connection):
        return {
            revision_id: evaluate_revision(
                connection, revision_id, config
            )
            for revision_id in ids
        }
