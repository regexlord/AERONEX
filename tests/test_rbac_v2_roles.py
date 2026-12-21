import pytest

from backend.permissions.roles import (
    Capability,
    ROLE_ADMIN,
    ROLE_VIEWER,
    ROLE_LIMITED,
    VALID_ROLES,
    ROLE_NAMES,
    ROLE_CAPABILITIES,
    is_valid_role,
    is_admin,
    is_viewer,
    is_limited,
    has_capability,
    can_read_all_records,
    requires_record_permission,
)

from backend.permissions.access import (
    can_access,
    filter_records,
    require_record_access,
)

from fastapi import HTTPException


pytestmark = [
    pytest.mark.unit,
    pytest.mark.security,
]


@pytest.mark.parametrize(
    "role",
    ["01", "02", "03"],
)
def test_valid_role(role):

    assert is_valid_role(role)


@pytest.mark.parametrize(
    "role",
    [
        None, "", "04", "00", "1",
        1, True, "admin", "ADMIN",
        " 01", "01 ", "01\\n",
        [], {}, (), b"01",
    ],
)
def test_invalid_role_denied(role):

    assert not is_valid_role(role)
    assert not is_admin(role)
    assert not is_viewer(role)
    assert not is_limited(role)
    assert not can_read_all_records(role)
    assert not requires_record_permission(role)

    for capability in Capability:
        assert not has_capability(role, capability)


@pytest.mark.parametrize(
    "role",
    ["01", "02", "03"],
)
@pytest.mark.parametrize(
    "capability",
    list(Capability),
)
def test_capability_matrix(role, capability):

    if role == ROLE_ADMIN:
        expected = True

    elif role == ROLE_VIEWER:
        expected = capability in {
            Capability.READ_ALL_RECORDS,
            Capability.READ_GRANTED_RECORDS,
        }

    else:
        expected = (
            capability
            == Capability.READ_GRANTED_RECORDS
        )

    assert has_capability(
        role, capability
    ) is expected


@pytest.mark.parametrize(
    "capability",
    [
        None, "", "unknown", 1,
        True, [], {}, "manage_users",
    ],
)
def test_invalid_capability_denied(capability):

    assert not has_capability(
        ROLE_ADMIN, capability
    )


@pytest.mark.parametrize(
    "role",
    ["01", "02", "03"],
)
def test_role_helpers(role):

    assert is_admin(role) is (role == "01")
    assert is_viewer(role) is (role == "02")
    assert is_limited(role) is (role == "03")

    assert can_read_all_records(role) is (
        role in ("01", "02")
    )

    assert requires_record_permission(role) is (
        role == "03"
    )


def test_registry_immutable():

    assert VALID_ROLES == {"01", "02", "03"}

    with pytest.raises(TypeError):
        ROLE_NAMES["04"] = "Unknown"

    with pytest.raises(TypeError):
        ROLE_CAPABILITIES["04"] = frozenset()

    with pytest.raises(AttributeError):
        ROLE_CAPABILITIES["03"].add(
            Capability.MANAGE_USERS
        )


@pytest.mark.parametrize(
    "role",
    ["00", "04", "", None, "admin"],
)
def test_unknown_role_record_access_denied(role):

    user = {"role": role, "name": "test"}

    record = {
        "id": 1,
        "kind": "document",
        "code": "A-01",
    }

    permissions = {
        ("category", "document"),
        ("record", "1"),
        ("branch", "A"),
    }

    assert not can_access(
        user, record, permissions
    )

    assert filter_records(
        None, user, [record]
    ) == []

    with pytest.raises(HTTPException) as error:
        require_record_access(
            None, user, record
        )

    assert error.value.status_code == 404


def test_limited_default_deny():

    user = {"role": ROLE_LIMITED}

    record = {
        "id": 1,
        "kind": "document",
        "code": "A-01",
    }

    assert not can_access(
        user, record, set()
    )


@pytest.mark.parametrize(
    "role",
    [ROLE_ADMIN, ROLE_VIEWER],
)
def test_existing_read_access_preserved(role):

    assert can_access(
        {"role": role},
        {"id": 1},
        set(),
    )
