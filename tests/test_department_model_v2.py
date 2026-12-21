from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from uuid import UUID

import pytest

from backend.permissions.departments import (
    Department,
    normalize_department_name,
    department_name_key,
    validate_description,
    validate_identity,
    create_department,
    update_department,
    set_department_active,
    department_is_eligible,
)

pytestmark = pytest.mark.security

ACTOR = "12345678-1234-4234-8234-123456789abc"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=1)


@pytest.fixture
def department():
    return create_department(
        "Engineering",
        ACTOR,
        description="Technical department",
        now=NOW,
    )


@pytest.mark.parametrize(
    "value,expected",
    [
        ("Engineering", "Engineering"),
        ("  Engineering  ", "Engineering"),
        ("Research   Development", "Research Development"),
        ("Quality Assurance", "Quality Assurance"),
        ("ＡＢＣ", "ABC"),
        ("Ar-Ge", "Ar-Ge"),
        ("Kalite", "Kalite"),
    ],
)
def test_name_normalization(value, expected):
    assert normalize_department_name(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        None, 1, True, [], {},
        "", " ", "x" * 121,
        "Name\x00", "Name\n",
        "Name\t", "Name\u200b",
        "Name\u202e",
    ],
)
def test_invalid_names(value):
    with pytest.raises(ValueError):
        normalize_department_name(value)


@pytest.mark.parametrize(
    "first,second",
    [
        ("Engineering", "engineering"),
        ("QUALITY", "Quality"),
        ("Research   Development", "research development"),
        ("ＡＢＣ", "abc"),
        ("Straße", "STRASSE"),
        ("Café", "Cafe\u0301"),
    ],
)
def test_canonical_name_keys(first, second):
    assert department_name_key(first) == department_name_key(second)


@pytest.mark.parametrize(
    "value",
    [
        None, True, 1, [], {},
        "x" * 2001,
        "text\x00",
        "text\u202e",
    ],
)
def test_invalid_description(value):
    with pytest.raises(ValueError):
        validate_description(value)


@pytest.mark.parametrize(
    "value",
    [
        None, 1, True, "",
        "invalid",
        ACTOR.upper(),
        " " + ACTOR,
        ACTOR.replace("-", ""),
        "00000000-0000-0000-0000-000000000000",
    ],
)
def test_invalid_identity(value):
    with pytest.raises(ValueError):
        validate_identity(value)


def test_department_creation(department):

    assert type(department) is Department
    assert UUID(department.department_id).version == 4
    assert department.name == "Engineering"
    assert department.name_key == "engineering"
    assert department.is_active is True
    assert department.created_by == ACTOR
    assert department.created_at == NOW
    assert department.updated_at == NOW


def test_unique_generated_identities():

    identities = {
        create_department("Engineering", ACTOR).department_id
        for _ in range(100)
    }

    assert len(identities) == 100


def test_department_is_immutable(department):

    with pytest.raises(FrozenInstanceError):
        department.department_id = ACTOR


def test_rename_preserves_identity(department):

    updated = update_department(
        department,
        name="Research",
        now=LATER,
    )

    assert updated.department_id == department.department_id
    assert updated.created_by == department.created_by
    assert updated.created_at == department.created_at
    assert updated.updated_at == LATER
    assert updated.name == "Research"
    assert department.name == "Engineering"


def test_description_update(department):

    updated = update_department(
        department,
        description="New description",
        now=LATER,
    )

    assert updated.description == "New description"
    assert updated.department_id == department.department_id
    assert updated.name == department.name


def test_deactivation(department):

    inactive = set_department_active(
        department, False, now=LATER
    )

    assert inactive.is_active is False
    assert inactive.department_id == department.department_id
    assert inactive.created_at == department.created_at
    assert inactive.updated_at == LATER
    assert not department_is_eligible(inactive)
    assert department_is_eligible(department)


def test_reactivation(department):

    inactive = set_department_active(
        department, False, now=LATER
    )

    restored = set_department_active(
        inactive,
        True,
        now=LATER + timedelta(hours=1),
    )

    assert restored.department_id == department.department_id
    assert restored.is_active is True
    assert department_is_eligible(restored)


def test_idempotent_status(department):

    assert set_department_active(
        department, True, now=LATER
    ) is department


@pytest.mark.parametrize(
    "active",
    [None, 0, 1, "true", "false", [], {}],
)
def test_invalid_status(department, active):

    with pytest.raises(ValueError):
        set_department_active(department, active, now=LATER)


@pytest.mark.parametrize(
    "value",
    [None, {}, [], 1, True, "Engineering"],
)
def test_invalid_department_not_eligible(value):
    assert department_is_eligible(value) is False


def test_timezone_conversion():

    local = datetime(
        2026, 1, 1, 3,
        tzinfo=timezone(timedelta(hours=3)),
    )

    department = create_department(
        "Engineering", ACTOR, now=local
    )

    assert department.created_at == NOW
    assert department.created_at.tzinfo is timezone.utc


def test_naive_timestamp_rejected():

    with pytest.raises(ValueError):
        create_department(
            "Engineering",
            ACTOR,
            now=datetime(2026, 1, 1),
        )


def test_update_timestamp_regression(department):

    with pytest.raises(ValueError):
        update_department(
            department,
            name="Research",
            now=NOW - timedelta(seconds=1),
        )


def test_status_timestamp_regression(department):

    with pytest.raises(ValueError):
        set_department_active(
            department,
            False,
            now=NOW - timedelta(seconds=1),
        )


def test_invalid_timestamp_order(department):

    with pytest.raises(ValueError):
        replace(
            department,
            updated_at=NOW - timedelta(seconds=1),
        )


def test_inactive_rename_does_not_activate(department):

    inactive = set_department_active(
        department, False, now=LATER
    )

    updated = update_department(
        inactive,
        name="Research",
        now=LATER,
    )

    assert updated.is_active is False
    assert not department_is_eligible(updated)


def test_description_clear(department):

    updated = update_department(
        department,
        description="",
        now=LATER,
    )

    assert updated.description == ""
