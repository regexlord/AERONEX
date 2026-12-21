from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.permissions.permission_metadata import (
    PermissionMetadata,
    PermissionStatus as Status,
    create_permission_metadata,
    permission_status,
    permission_is_effective,
    revoke_permission_metadata,
)

pytestmark = pytest.mark.security

ADMIN = "12345678-1234-4234-8234-123456789abc"
SECOND_ADMIN = "22345678-1234-4234-8234-123456789abc"

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=1)


def metadata(**kwargs):
    values = {
        "reason": "Approved access",
        "now": NOW,
    }
    values.update(kwargs)

    return create_permission_metadata(
        ADMIN, **values
    )


@pytest.mark.parametrize("temporary", [True, False])
def test_creation(temporary):
    item = metadata(
        description=" Engineering records ",
        expires_at=LATER if temporary else None,
    )

    assert item.granted_by == ADMIN
    assert item.reason == "Approved access"
    assert item.description == "Engineering records"
    assert item.created_at == NOW
    assert item.is_permanent is not temporary
    assert item.revoked_at is None
    assert item.revoked_by is None
    assert item.revoke_reason is None


@pytest.mark.parametrize(
    "reason",
    [
        None, True, 1, [], {},
        "", " ", "x"*2001, "bad\x00text",
    ],
)
def test_invalid_reason(reason):
    with pytest.raises(ValueError):
        metadata(reason=reason)


@pytest.mark.parametrize(
    "description",
    [
        None, True, 1, [], {},
        "x"*2001, "bad\x00text",
    ],
)
def test_invalid_description(description):
    with pytest.raises(ValueError):
        metadata(description=description)


@pytest.mark.parametrize(
    "actor",
    [
        None, True, 1, "", "admin",
        "00000000-0000-0000-0000-000000000000",
        "12345678-1234-4234-8234-123456789ABC",
    ],
)
def test_invalid_grant_identity(actor):
    with pytest.raises(ValueError):
        create_permission_metadata(
            actor, reason="Approved", now=NOW
        )


@pytest.mark.parametrize(
    "expiration",
    [
        NOW,
        NOW-timedelta(microseconds=1),
        datetime(2026, 1, 2),
        "2026-01-02",
        True,
    ],
)
def test_invalid_expiration(expiration):
    with pytest.raises(ValueError):
        metadata(expires_at=expiration)


@pytest.mark.parametrize(
    "offset,expected",
    [
        (-1, Status.PENDING),
        (0, Status.ACTIVE),
        (1, Status.ACTIVE),
        (3599, Status.ACTIVE),
        (3600, Status.EXPIRED),
        (3601, Status.EXPIRED),
    ],
)
def test_temporary_status(offset, expected):
    item = metadata(expires_at=LATER)
    current = NOW + timedelta(seconds=offset)

    assert permission_status(
        item, now=current
    ) is expected

    assert permission_is_effective(
        item, now=current
    ) is (expected is Status.ACTIVE)


@pytest.mark.parametrize(
    "offset,expected",
    [
        (-1, Status.PENDING),
        (0, Status.ACTIVE),
        (1, Status.ACTIVE),
        (86400, Status.ACTIVE),
    ],
)
def test_permanent_status(offset, expected):
    item = metadata()

    assert permission_status(
        item,
        now=NOW+timedelta(seconds=offset),
    ) is expected


def test_microsecond_expiration():
    item = metadata(expires_at=LATER)

    assert permission_is_effective(
        item, now=LATER-timedelta(microseconds=1)
    )

    assert not permission_is_effective(
        item, now=LATER
    )


def test_utc_normalization():
    zone = timezone(timedelta(hours=3))

    item = metadata(
        now=NOW.astimezone(zone),
        expires_at=LATER.astimezone(zone),
    )

    assert item.created_at == NOW
    assert item.expires_at == LATER
    assert item.created_at.tzinfo is timezone.utc
    assert item.expires_at.tzinfo is timezone.utc


@pytest.mark.parametrize("temporary", [True, False])
def test_revocation(temporary):
    item = metadata(
        expires_at=LATER if temporary else None
    )

    revoked = revoke_permission_metadata(
        item,
        SECOND_ADMIN,
        reason=" Access no longer required ",
        now=NOW+timedelta(minutes=5),
    )

    assert item.revoked_at is None
    assert revoked.granted_by == ADMIN
    assert revoked.created_at == NOW
    assert revoked.reason == item.reason
    assert revoked.description == item.description
    assert revoked.expires_at == item.expires_at
    assert revoked.revoked_by == SECOND_ADMIN
    assert revoked.revoke_reason == (
        "Access no longer required"
    )

    assert permission_status(
        revoked,
        now=NOW+timedelta(minutes=5),
    ) is Status.REVOKED


def test_revocation_boundary():
    item = metadata()

    revoked = revoke_permission_metadata(
        item, ADMIN,
        reason="Policy change",
        now=LATER,
    )

    assert permission_is_effective(
        revoked,
        now=LATER-timedelta(microseconds=1),
    )

    assert not permission_is_effective(
        revoked, now=LATER
    )

    assert not permission_is_effective(
        revoked, now=LATER+timedelta(days=1)
    )


def test_revoked_status_precedes_expired():
    item = metadata(expires_at=LATER)

    revoked = revoke_permission_metadata(
        item, ADMIN,
        reason="Policy change",
        now=NOW,
    )

    assert permission_status(
        revoked, now=LATER
    ) is Status.REVOKED


def test_expired_permission_can_be_revoked():
    item = metadata(expires_at=LATER)

    revoked = revoke_permission_metadata(
        item, ADMIN,
        reason="Administrative closure",
        now=LATER+timedelta(seconds=1),
    )

    assert permission_status(
        revoked, now=LATER
    ) is Status.EXPIRED

    assert permission_status(
        revoked, now=LATER+timedelta(seconds=1)
    ) is Status.REVOKED


def test_double_revocation_blocked():
    item = revoke_permission_metadata(
        metadata(), ADMIN,
        reason="Original reason",
        now=NOW,
    )

    with pytest.raises(ValueError):
        revoke_permission_metadata(
            item, SECOND_ADMIN,
            reason="Overwrite attempt",
            now=LATER,
        )

    assert item.revoked_by == ADMIN
    assert item.revoke_reason == "Original reason"


@pytest.mark.parametrize(
    "reason",
    ["", " ", None, True, "x"*2001, "bad\x00"],
)
def test_invalid_revocation_reason(reason):
    with pytest.raises(ValueError):
        revoke_permission_metadata(
            metadata(), ADMIN,
            reason=reason, now=NOW,
        )


@pytest.mark.parametrize(
    "actor",
    [None, "", True, "admin", 1],
)
def test_invalid_revocation_identity(actor):
    with pytest.raises(ValueError):
        revoke_permission_metadata(
            metadata(), actor,
            reason="Policy change",
            now=NOW,
        )


@pytest.mark.parametrize(
    "timestamp",
    [
        NOW-timedelta(microseconds=1),
        datetime(2026, 1, 2),
        "invalid",
        True,
    ],
)
def test_invalid_revocation_timestamp(timestamp):
    with pytest.raises(ValueError):
        revoke_permission_metadata(
            metadata(), ADMIN,
            reason="Policy change",
            now=timestamp,
        )


@pytest.mark.parametrize(
    "fields",
    [
        {"revoked_at": NOW},
        {"revoked_by": ADMIN},
        {"revoke_reason": "Reason"},
        {
            "revoked_at": NOW,
            "revoked_by": ADMIN,
        },
        {
            "revoked_at": NOW,
            "revoke_reason": "Reason",
        },
        {
            "revoked_by": ADMIN,
            "revoke_reason": "Reason",
        },
    ],
)
def test_partial_revocation_rejected(fields):
    with pytest.raises(ValueError):
        replace(metadata(), **fields)


@pytest.mark.parametrize(
    "fields",
    [
        {"reason": " Approved "},
        {"description": " Records "},
        {"created_at": datetime(2026, 1, 1)},
        {"granted_by": "admin"},
    ],
)
def test_noncanonical_metadata_rejected(fields):
    with pytest.raises(ValueError):
        replace(metadata(), **fields)


@pytest.mark.parametrize(
    "invalid",
    [None, True, 1, {}, [], "ACTIVE"],
)
def test_invalid_metadata_fail_closed(invalid):
    assert not permission_is_effective(
        invalid, now=NOW
    )


@pytest.mark.parametrize(
    "invalid_now",
    [None, True, 1, "", datetime(2026, 1, 1)],
)
def test_invalid_evaluation_time(invalid_now):
    assert not permission_is_effective(
        metadata(), now=invalid_now
    )


def test_metadata_immutable():
    item = metadata()

    with pytest.raises(AttributeError):
        item.granted_by = SECOND_ADMIN

    with pytest.raises(AttributeError):
        item.reason = "Changed"


def test_reason_description_length_boundary():
    item = metadata(
        reason="r"*2000,
        description="d"*2000,
    )

    assert len(item.reason) == 2000
    assert len(item.description) == 2000


def test_new_grant_does_not_modify_revoked_metadata():
    old = revoke_permission_metadata(
        metadata(), ADMIN,
        reason="Original grant closed",
        now=LATER,
    )

    new = metadata(
        reason="New approval",
        now=LATER+timedelta(seconds=1),
    )

    assert old.revoked_at == LATER
    assert old.revoke_reason == "Original grant closed"
    assert new.revoked_at is None
    assert new.created_at > old.created_at
    assert new.reason == "New approval"
