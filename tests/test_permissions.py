
from backend.permissions.access import (
    can_access,
    matches_branch
)


RECORD = {
    "id": 125,
    "code": "ALI-01-02",
    "kind": "document"
}

ADMIN = {"role": "01"}
VIEWER = {"role": "02"}
LIMITED = {"role": "03"}


def test_admin_full_access():
    assert can_access(ADMIN, RECORD, set())


def test_viewer_full_access():
    assert can_access(VIEWER, RECORD, set())


def test_limited_default_denied():
    assert not can_access(LIMITED, RECORD, set())


def test_category_permission():
    assert can_access(
        LIMITED, RECORD, {("category", "document")}
    )


def test_wrong_category():
    assert not can_access(
        LIMITED, RECORD, {("category", "image")}
    )


def test_branch_permission():
    assert can_access(
        LIMITED, RECORD, {("branch", "ALI-01")}
    )


def test_root_permission():
    assert can_access(
        LIMITED, RECORD, {("branch", "ALI")}
    )


def test_wrong_branch():
    assert not can_access(
        LIMITED, RECORD, {("branch", "ALI-02")}
    )


def test_record_permission():
    assert can_access(
        LIMITED, RECORD, {("record", "125")}
    )


def test_wrong_record():
    assert not can_access(
        LIMITED, RECORD, {("record", "126")}
    )


def test_branch_boundary():
    assert not matches_branch("ALI-010", "ALI-01")


def test_unknown_role_denied():
    assert not can_access(
        {"role": "99"}, RECORD,
        {("record", "125")}
    )
