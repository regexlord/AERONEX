from dataclasses import FrozenInstanceError
from itertools import product, permutations

import pytest

from backend.permissions.model import (
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
    PermissionRule,
    resolve_matching_effects,
    resolve_matching_rules,
)

pytestmark = pytest.mark.security

ALLOW = PermissionEffect.ALLOW
DENY = PermissionEffect.DENY


@pytest.mark.parametrize(
    "scope,expected",
    [
        (PermissionScope.CATEGORY, "category"),
        (PermissionScope.BRANCH, "branch"),
        (PermissionScope.RECORD, "record"),
    ],
)
def test_scope_values(scope, expected):
    assert scope.value == expected


@pytest.mark.parametrize(
    "scope,effect,origin",
    list(product(
        PermissionScope,
        PermissionEffect,
        PermissionOrigin,
    )),
)
def test_valid_rule(scope, effect, origin):

    rule = PermissionRule(
        scope, "target", effect, origin
    )

    assert rule.scope is scope
    assert rule.effect is effect
    assert rule.origin is origin
    assert rule.target == "target"


@pytest.mark.parametrize(
    "field,value",
    [
        ("scope", "category"),
        ("scope", "invalid"),
        ("scope", None),
        ("effect", "ALLOW"),
        ("effect", "DENY"),
        ("effect", "allow"),
        ("effect", None),
        ("effect", True),
        ("origin", "individual"),
        ("origin", "department"),
        ("origin", None),
        ("target", ""),
        ("target", " "),
        ("target", " target"),
        ("target", "target "),
        ("target", None),
        ("target", 123),
        ("target", True),
    ],
)
def test_invalid_rule(field, value):

    arguments = {
        "scope": PermissionScope.CATEGORY,
        "target": "document",
        "effect": ALLOW,
        "origin": PermissionOrigin.INDIVIDUAL,
    }

    arguments[field] = value

    with pytest.raises(ValueError):
        PermissionRule(**arguments)


def test_rule_is_immutable():

    rule = PermissionRule(
        PermissionScope.CATEGORY,
        "document",
        ALLOW,
        PermissionOrigin.INDIVIDUAL,
    )

    with pytest.raises(FrozenInstanceError):
        rule.effect = DENY


@pytest.mark.parametrize(
    "effects",
    [
        sequence
        for size in range(5)
        for sequence in product(
            (ALLOW, DENY), repeat=size
        )
    ],
)
def test_effect_resolution(effects):

    expected = (
        ALLOW
        if effects and DENY not in effects
        else DENY
    )

    assert resolve_matching_effects(effects) is expected


@pytest.mark.parametrize(
    "invalid",
    [None, "", "ALLOW", "DENY", 1, True, (), {}],
)
def test_invalid_effect_fails_closed(invalid):

    assert resolve_matching_effects(
        [ALLOW, invalid]
    ) is DENY

    assert resolve_matching_effects(
        [invalid, ALLOW]
    ) is DENY


@pytest.mark.parametrize(
    "individual,department",
    list(product(
        (None, ALLOW, DENY),
        repeat=2,
    )),
)
def test_individual_department_conflict(
    individual, department
):

    rules = []

    if individual is not None:
        rules.append(PermissionRule(
            PermissionScope.RECORD,
            "1",
            individual,
            PermissionOrigin.INDIVIDUAL,
        ))

    if department is not None:
        rules.append(PermissionRule(
            PermissionScope.CATEGORY,
            "document",
            department,
            PermissionOrigin.DEPARTMENT,
        ))

    expected = (
        DENY
        if DENY in (individual, department)
        or (individual is None and department is None)
        else ALLOW
    )

    for ordering in permutations(rules):
        assert resolve_matching_rules(ordering) is expected


@pytest.mark.parametrize(
    "allow_scope,deny_scope",
    list(product(PermissionScope, repeat=2)),
)
def test_deny_overrides_all_matching_scopes(
    allow_scope, deny_scope
):

    rules = [
        PermissionRule(
            allow_scope,
            "allow-target",
            ALLOW,
            PermissionOrigin.INDIVIDUAL,
        ),
        PermissionRule(
            deny_scope,
            "deny-target",
            DENY,
            PermissionOrigin.DEPARTMENT,
        ),
    ]

    assert resolve_matching_rules(rules) is DENY
    assert resolve_matching_rules(reversed(rules)) is DENY


@pytest.mark.parametrize(
    "invalid",
    [None, {}, (), "ALLOW", 1, True],
)
def test_malformed_rule_fails_closed(invalid):

    valid = PermissionRule(
        PermissionScope.RECORD,
        "1",
        ALLOW,
        PermissionOrigin.INDIVIDUAL,
    )

    assert resolve_matching_rules(
        [valid, invalid]
    ) is DENY

    assert resolve_matching_rules(
        [invalid, valid]
    ) is DENY


def test_empty_rule_set_denied():
    assert resolve_matching_rules([]) is DENY
