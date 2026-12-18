from datetime import datetime, timezone, timedelta
from dataclasses import astuple
import pytest

from backend.permissions.metadata_validation import (
    validate_metadata_batch,
)
from backend.permissions.field_metadata import (
    validate_field_metadata_batch,
    field_permission_status,
)
from backend.permissions.permission_metadata import (
    permission_status,
)
from backend.permissions.permission_lifecycle import (
    PermissionLifecycleError,
)

ACTOR = "12345678-1234-4234-8234-123456789abc"
CREATED = "2026-12-01T00:00:00.000000+00:00"
EXPIRES = "2026-12-03T00:00:00.000000+00:00"
REVOKED = "2026-12-02T00:00:00.000000+00:00"

BASE = (
    ACTOR, "Authorized access", "Description",
    CREATED, EXPIRES, None, None, None,
)


def compare(rows):
    old = validate_metadata_batch(rows)
    new = validate_field_metadata_batch(rows)

    assert len(old) == len(new)

    for a, b in zip(old, new):
        assert astuple(a) == astuple(b)

        for day in (30, 1, 2, 3, 4):
            month = 11 if day == 30 else 12

            now = datetime(
                2026, month, day,
                tzinfo=timezone.utc,
            )

            assert permission_status(
                a, now=now
            ) is field_permission_status(
                b, now=now
            )


@pytest.mark.parametrize(
    "size", [0, 1, 10, 100, 500, 1000]
)
@pytest.mark.parametrize(
    "mode", ["same", "mixed", "unique"]
)
def test_batch_equivalence(size, mode):
    rows = []

    for i in range(size):
        n = (
            0 if mode == "same"
            else i % 100 if mode == "mixed"
            else i
        )

        rows.append((
            ACTOR, f"Reason {n}",
            f"Description {n}",
            CREATED, EXPIRES,
            None, None, None,
        ))

    compare(rows)


@pytest.mark.parametrize(
    "description",
    [
        "", "Normal text", "T?rk?e a??klama",
        "?????????", "???", "Engineering",
        "Line one\nLine two", "A\tB",
        "A" * 2000, "Test ??",
    ],
)
def test_valid_text(description):
    row = list(BASE)
    row[2] = description
    compare([row])


@pytest.mark.parametrize(
    "index,value",
    [
        (0, ""),
        (0, "invalid"),
        (0, ACTOR.upper()),
        (0, "00000000-0000-0000-0000-000000000000"),
        (0, None),
        (0, 123),
        (1, ""),
        (1, " "),
        (1, " leading"),
        (1, "trailing "),
        (1, "bad\x00text"),
        (1, "bad\x7ftext"),
        (1, "bad\u200btext"),
        (1, "x" * 2001),
        (2, None),
        (2, " bad"),
        (2, "bad\x85text"),
        (2, "bad\u202etext"),
        (2, "bad\ue000text"),
        (2, "bad\u0378text"),
        (2, "bad\ud800text"),
        (3, "invalid"),
        (3, "2026-12-01T00:00:00"),
        (3, "2026-12-01T00:00:00Z"),
        (3, "2026-12-01T01:00:00.000000+01:00"),
        (3, "2026-02-30T00:00:00.000000+00:00"),
        (4, CREATED),
        (4, "2026-11-30T00:00:00.000000+00:00"),
        (5, REVOKED),
        (6, ACTOR),
        (7, "Revoked"),
    ],
)
def test_invalid_fields(index, value):
    row = list(BASE)
    row[index] = value

    for validator in (
        validate_metadata_batch,
        validate_field_metadata_batch,
    ):
        with pytest.raises(PermissionLifecycleError):
            validator([BASE, row])


@pytest.mark.parametrize(
    "revoked_at",
    [CREATED, REVOKED, EXPIRES],
)
def test_revocation_equivalence(revoked_at):
    row = list(BASE)
    row[5:] = [
        revoked_at, ACTOR, "Revoked access"
    ]
    compare([row])


@pytest.mark.parametrize(
    "revoked_at,actor,reason",
    [
        (REVOKED, None, "Reason"),
        (REVOKED, ACTOR, None),
        (None, ACTOR, "Reason"),
        (REVOKED, ACTOR, ""),
        (REVOKED, "invalid", "Reason"),
        (
            "2026-11-30T00:00:00.000000+00:00",
            ACTOR, "Reason",
        ),
    ],
)
def test_invalid_revocation(revoked_at, actor, reason):
    row = list(BASE)
    row[5:] = [revoked_at, actor, reason]

    for validator in (
        validate_metadata_batch,
        validate_field_metadata_batch,
    ):
        with pytest.raises(PermissionLifecycleError):
            validator([row])


@pytest.mark.parametrize("number", range(128))
def test_ascii_character_equivalence(number):
    row = list(BASE)
    row[2] = "A" + chr(number) + "B"

    try:
        expected = validate_metadata_batch([row])
    except PermissionLifecycleError:
        with pytest.raises(PermissionLifecycleError):
            validate_field_metadata_batch([row])
    else:
        actual = validate_field_metadata_batch([row])
        assert astuple(expected[0]) == astuple(actual[0])


def test_no_cross_batch_cache():
    first = validate_field_metadata_batch([BASE])
    second = validate_field_metadata_batch([BASE])

    assert first == second
    assert first[0] is not second[0]


def test_permanent_permission():
    row = list(BASE)
    row[4] = None
    compare([row])


def test_exact_time_boundaries():
    row = list(BASE)
    row[5:] = [REVOKED, ACTOR, "Revoked"]

    old = validate_metadata_batch([row])[0]
    new = validate_field_metadata_batch([row])[0]

    for boundary in (
        old.created_at,
        old.expires_at,
        old.revoked_at,
    ):
        for offset in (-1, 0, 1):
            now = boundary + timedelta(
                microseconds=offset
            )

            assert permission_status(
                old, now=now
            ) is field_permission_status(
                new, now=now
            )
