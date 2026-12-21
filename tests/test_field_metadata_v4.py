from datetime import datetime, timezone, timedelta
from dataclasses import astuple
import pytest

from backend.permissions.field_metadata_v2 import (
    validate_field_metadata_batch as old_validate,
    field_permission_status,
)
from backend.permissions.field_metadata_v4 import (
    validate_field_metadata_batch as new_validate,
    permission_statuses_at,
)
from backend.permissions.permission_lifecycle import (
    PermissionLifecycleError,
)

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)
ACTOR = "12345678-1234-4234-8234-123456789abc"

def stamp(value):
    return value.isoformat(timespec="microseconds")

def make_row(created, expires=None, revoked=None):
    return (
        ACTOR,
        "Test reason",
        "Test description",
        stamp(created),
        stamp(expires) if expires is not None else None,
        stamp(revoked) if revoked is not None else None,
        ACTOR if revoked is not None else None,
        "Revoked" if revoked is not None else None,
    )

@pytest.mark.parametrize("creation_offset", [-2, -1, 0, 1, 2])
@pytest.mark.parametrize("expiration_offset", [None, 1, 2, 3])
@pytest.mark.parametrize("revocation_offset", [None, 0, 1, 2])
def test_lifecycle_equivalence(
    creation_offset,
    expiration_offset,
    revocation_offset,
):
    created = NOW + timedelta(days=creation_offset)

    expires = (
        None if expiration_offset is None
        else created + timedelta(days=expiration_offset)
    )

    revoked = (
        None if revocation_offset is None
        else created + timedelta(days=revocation_offset)
    )

    row = make_row(created, expires, revoked)

    old = old_validate([row])
    new = new_validate([row])

    assert astuple(old[0]) == astuple(new[0])

    for offset in (-3, -1, 0, 1, 3, 5):
        current = NOW + timedelta(days=offset)

        assert permission_statuses_at(
            new, now=current
        ) == (
            field_permission_status(
                old[0], now=current
            ),
        )

@pytest.mark.parametrize("field", range(8))
@pytest.mark.parametrize("invalid", [123, True, b"x", [], {}])
def test_invalid_metadata_type(field, invalid):
    row = list(make_row(NOW))
    row[field] = invalid

    for validator in (old_validate, new_validate):
        with pytest.raises(PermissionLifecycleError):
            validator([row])

@pytest.mark.parametrize("description", [
    "Valid",
    "Turkish description",
    "Muhendislik",
    "Engineering",
    "Line one\nLine two",
    "Column\tValue",
    "",
])
def test_metadata_equivalence(description):
    row = list(make_row(NOW))
    row[2] = description

    assert astuple(old_validate([row])[0]) == astuple(
        new_validate([row])[0]
    )

@pytest.mark.parametrize("description", [
    " leading",
    "trailing ",
    "bad\x00value",
    "bad\u200bvalue",
    "bad\x7fvalue",
    "x" * 2001,
])
def test_corrupt_metadata(description):
    row = list(make_row(NOW))
    row[2] = description

    for validator in (old_validate, new_validate):
        with pytest.raises(PermissionLifecycleError):
            validator([row])

@pytest.mark.parametrize("invalid", [
    None, 123, True, "invalid", {}, (),
    ("short",), ["short"],
])
def test_invalid_row(invalid):
    for validator in (old_validate, new_validate):
        with pytest.raises(PermissionLifecycleError):
            validator([invalid])

@pytest.mark.parametrize("invalid", [
    None, 123, True, "invalid", {},
])
def test_invalid_collection(invalid):
    for validator in (old_validate, new_validate):
        with pytest.raises(PermissionLifecycleError):
            validator(invalid)

@pytest.mark.parametrize("character", range(128))
def test_ascii_equivalence(character):
    row = list(make_row(NOW))
    row[2] = "A" + chr(character) + "B"

    try:
        expected = old_validate([row])
    except PermissionLifecycleError:
        with pytest.raises(PermissionLifecycleError):
            new_validate([row])
    else:
        actual = new_validate([row])
        assert astuple(expected[0]) == astuple(actual[0])

def test_no_cross_request_status_cache():
    rows = new_validate([
        make_row(NOW, NOW + timedelta(seconds=1))
    ])

    assert permission_statuses_at(
        rows, now=NOW
    )[0].name == "ACTIVE"

    assert permission_statuses_at(
        rows, now=NOW + timedelta(seconds=1)
    )[0].name == "EXPIRED"

def test_empty_metadata():
    assert new_validate([]) == ()
    assert permission_statuses_at([], now=NOW) == ()

def test_exact_lifecycle_boundaries():
    created = NOW
    expires = NOW + timedelta(days=2)
    revoked = NOW + timedelta(days=1)

    row = make_row(created, expires, revoked)

    old = old_validate([row])
    new = new_validate([row])

    for boundary in (created, expires, revoked):
        for offset in (-1, 0, 1):
            current = boundary + timedelta(
                microseconds=offset
            )

            assert permission_statuses_at(
                new, now=current
            ) == (
                field_permission_status(
                    old[0], now=current
                ),
            )


from backend.permissions.field_metadata_v2 import (
    validate_timestamp as old_timestamp,
)

from backend.permissions.field_metadata_v4 import (
    validate_timestamp as new_timestamp,
)


@pytest.mark.parametrize("value", [
    "2026-12-03T00:00:00.000000+00:00",
    "2000-02-29T23:59:59.999999+00:00",
    "0001-01-01T00:00:00.000000+00:00",
    "9999-12-31T23:59:59.999999+00:00",
    "1900-02-29T00:00:00.000000+00:00",
    "2026-02-29T00:00:00.000000+00:00",
    "2026-13-01T00:00:00.000000+00:00",
    "2026-12-32T00:00:00.000000+00:00",
    "2026-12-03T24:00:00.000000+00:00",
    "2026-12-03T00:60:00.000000+00:00",
    "2026-12-03T00:00:60.000000+00:00",
    "2026-12-03T00:00:00Z",
    "2026-12-03T00:00:00.000000-00:00",
    "2026-12-03T00:00:00.000000+01:00",
    "2026-12-03 00:00:00.000000+00:00",
    "2026-12-03T00:00:00.00000+00:00",
    "2026-12-03T00:00:00.0000000+00:00",
    "2026-12-03T00:00:00.000000+00:00\n",
    "",
    None,
    123,
    True,
    b"2026-12-03",
])
def test_timestamp_equivalence(value):
    try:
        expected = old_timestamp(value)
    except (ValueError, TypeError, OverflowError):
        with pytest.raises(
            (ValueError, TypeError, OverflowError)
        ):
            new_timestamp(value)
    else:
        assert new_timestamp(value) == expected


@pytest.mark.parametrize("index", range(100))
def test_unique_timestamp_metadata(index):
    created = NOW + timedelta(
        microseconds=index
    )

    expires = created + timedelta(
        days=1,
        microseconds=index,
    )

    revoked = created + timedelta(
        hours=12,
        microseconds=index,
    )

    row = list(
        make_row(created, expires, revoked)
    )

    row[1] = "Unique reason " + str(index)
    row[2] = "Unique description " + str(index)

    old = old_validate([row])
    new = new_validate([row])

    assert astuple(old[0]) == astuple(new[0])

    for current in (
        created - timedelta(microseconds=1),
        created,
        revoked,
        expires,
    ):
        assert permission_statuses_at(
            new, now=current
        ) == (
            field_permission_status(
                old[0], now=current
            ),
        )
