import pytest

from backend.permissions.model import (
    PermissionRule,
    PermissionScope as Scope,
    PermissionEffect as Effect,
    PermissionOrigin as Origin,
)
from backend.permissions.resolver import evaluate_permission_rules

pytestmark = [pytest.mark.unit, pytest.mark.security]

RECORD = {
    "id": 42,
    "kind": "document",
    "code": "ROOT-01-02",
}

TARGETS = {
    Scope.CATEGORY: "document",
    Scope.BRANCH: "ROOT-01",
    Scope.RECORD: "42",
}


def rule(scope, effect, origin, target=None):
    return PermissionRule(
        scope,
        TARGETS[scope] if target is None else target,
        effect,
        origin,
    )


@pytest.mark.parametrize("individual_scope", list(Scope))
@pytest.mark.parametrize("department_scope", list(Scope))
@pytest.mark.parametrize("individual_effect", list(Effect))
@pytest.mark.parametrize("department_effect", list(Effect))
def test_cross_scope_conflict(
    individual_scope,
    department_scope,
    individual_effect,
    department_effect,
):
    individual = rule(
        individual_scope, individual_effect, Origin.INDIVIDUAL
    )
    department = rule(
        department_scope, department_effect, Origin.DEPARTMENT
    )

    expected = (
        individual_effect is Effect.ALLOW
        and department_effect is Effect.ALLOW
    )

    assert evaluate_permission_rules(
        "03", RECORD, [individual], [department],
        department_eligible=True,
    ) is expected


@pytest.mark.parametrize("scope", list(Scope))
@pytest.mark.parametrize("effect", list(Effect))
@pytest.mark.parametrize("eligible", [True, False])
def test_department_only(scope, effect, eligible):
    department = rule(scope, effect, Origin.DEPARTMENT)

    assert evaluate_permission_rules(
        "03", RECORD, (), [department],
        department_eligible=eligible,
    ) is (eligible and effect is Effect.ALLOW)


@pytest.mark.parametrize("scope", list(Scope))
@pytest.mark.parametrize("effect", list(Effect))
def test_individual_only(scope, effect):
    individual = rule(scope, effect, Origin.INDIVIDUAL)

    assert evaluate_permission_rules(
        "03", RECORD, [individual]
    ) is (effect is Effect.ALLOW)


@pytest.mark.parametrize("role", ["01", "02"])
@pytest.mark.parametrize("effect", list(Effect))
def test_unrestricted_roles_preserved(role, effect):
    individual = rule(Scope.RECORD, effect, Origin.INDIVIDUAL)
    department = rule(Scope.RECORD, effect, Origin.DEPARTMENT)

    assert evaluate_permission_rules(
        role, RECORD, [individual], [department],
        department_eligible=True,
    ) is True


@pytest.mark.parametrize("role", ["03", "04", "", None, 3])
def test_default_deny(role):
    assert evaluate_permission_rules(role, RECORD) is False


@pytest.mark.parametrize(
    "scope,target",
    [
        (Scope.CATEGORY, "image"),
        (Scope.BRANCH, "ROOT-010"),
        (Scope.BRANCH, "ROOT-02"),
        (Scope.RECORD, "43"),
    ],
)
def test_nonmatching_deny_does_not_override(scope, target):
    individual = rule(
        Scope.RECORD, Effect.ALLOW, Origin.INDIVIDUAL
    )
    department = rule(
        scope, Effect.DENY, Origin.DEPARTMENT, target
    )

    assert evaluate_permission_rules(
        "03", RECORD, [individual], [department],
        department_eligible=True,
    ) is True


@pytest.mark.parametrize(
    "target,expected",
    [
        ("ROOT", True),
        ("ROOT-01", True),
        ("ROOT-01-02", True),
        ("root-01", True),
        ("ROOT-010", False),
        ("ROOT-02", False),
        ("ROO", False),
    ],
)
def test_branch_boundary(target, expected):
    department = rule(
        Scope.BRANCH, Effect.ALLOW, Origin.DEPARTMENT, target
    )

    assert evaluate_permission_rules(
        "03", RECORD, (), [department],
        department_eligible=True,
    ) is expected


def test_inactive_department_deny_not_applied():
    individual = rule(
        Scope.RECORD, Effect.ALLOW, Origin.INDIVIDUAL
    )
    department = rule(
        Scope.RECORD, Effect.DENY, Origin.DEPARTMENT
    )

    assert evaluate_permission_rules(
        "03", RECORD, [individual], [department],
        department_eligible=False,
    ) is True


def test_department_reactivation_restores_deny():
    individual = rule(
        Scope.RECORD, Effect.ALLOW, Origin.INDIVIDUAL
    )
    department = rule(
        Scope.RECORD, Effect.DENY, Origin.DEPARTMENT
    )

    for eligible, expected in [
        (True, False), (False, True), (True, False)
    ]:
        assert evaluate_permission_rules(
            "03", RECORD, [individual], [department],
            department_eligible=eligible,
        ) is expected


@pytest.mark.parametrize(
    "invalid",
    [None, 1, "ALLOW", {}, ("record", "42")],
)
def test_malformed_individual_rule_denied(invalid):
    individual = rule(
        Scope.RECORD, Effect.ALLOW, Origin.INDIVIDUAL
    )

    assert evaluate_permission_rules(
        "03", RECORD, [individual, invalid]
    ) is False


@pytest.mark.parametrize(
    "invalid",
    [None, 1, "DENY", {}, ("record", "42")],
)
def test_malformed_department_rule_denied(invalid):
    individual = rule(
        Scope.RECORD, Effect.ALLOW, Origin.INDIVIDUAL
    )

    assert evaluate_permission_rules(
        "03", RECORD, [individual], [invalid],
        department_eligible=True,
    ) is False


@pytest.mark.parametrize("eligible", [None, 1, "true", []])
def test_invalid_department_status(eligible):
    department = rule(
        Scope.RECORD, Effect.ALLOW, Origin.DEPARTMENT
    )

    assert evaluate_permission_rules(
        "03", RECORD, (), [department],
        department_eligible=eligible,
    ) is False


def test_department_origin_cannot_be_individual():
    department = rule(
        Scope.RECORD, Effect.ALLOW, Origin.DEPARTMENT
    )

    assert evaluate_permission_rules(
        "03", RECORD, [department]
    ) is False


def test_individual_origin_cannot_be_department():
    individual = rule(
        Scope.RECORD, Effect.ALLOW, Origin.INDIVIDUAL
    )

    assert evaluate_permission_rules(
        "03", RECORD, (), [individual],
        department_eligible=True,
    ) is False


def test_deny_order_independence():
    allow = rule(
        Scope.CATEGORY, Effect.ALLOW, Origin.INDIVIDUAL
    )
    deny = rule(
        Scope.RECORD, Effect.DENY, Origin.INDIVIDUAL
    )

    for rules in ([allow, deny], [deny, allow]):
        assert evaluate_permission_rules(
            "03", RECORD, rules
        ) is False


def test_duplicate_allow_is_idempotent():
    allow = rule(
        Scope.RECORD, Effect.ALLOW, Origin.INDIVIDUAL
    )

    assert evaluate_permission_rules(
        "03", RECORD, [allow, allow]
    ) is True


@pytest.mark.parametrize("record", [None, {}, []])
def test_malformed_record_denied(record):
    allow = rule(
        Scope.RECORD, Effect.ALLOW, Origin.INDIVIDUAL
    )

    assert evaluate_permission_rules(
        "03", record, [allow]
    ) is False
