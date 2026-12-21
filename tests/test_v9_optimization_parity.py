
from datetime import datetime, timezone, timedelta
import random
import pytest

from backend.permissions.field_metadata_v3 import (
    validate_timestamp as old_timestamp,
    validate_field_metadata_batch as old_metadata,
)

from backend.permissions.field_metadata_v4 import (
    validate_timestamp as new_timestamp,
    validate_field_metadata_batch as new_metadata,
)

from backend.permissions.permission_lifecycle import (
    PermissionLifecycleError,
)

ACTOR = "00000000-0000-4000-8000-000000000001"
NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)
BASE = NOW.isoformat(timespec="microseconds")

def stamp(value):
    return value.isoformat(timespec="microseconds")

def outcome(function, value):
    try:
        return ("PASS", function(value))
    except Exception as exc:
        return ("FAIL", type(exc).__name__)

@pytest.mark.parametrize("year", [
    1, 4, 100, 400, 1600, 1900,
    1999, 2000, 2024, 2026, 2100, 9999,
])
def test_calendar_parity(year):
    for month in range(1, 13):
        for day in (1, 28, 29, 30, 31):
            value = (
                f"{year:04d}-{month:02d}-{day:02d}"
                "T23:59:59.999999+00:00"
            )

            assert (
                outcome(old_timestamp, value)
                == outcome(new_timestamp, value)
            )

@pytest.mark.parametrize("position", range(32))
def test_timestamp_character_mutation(position):
    for character in (
        "0", "9", "A", " ", "\x00",
        "\n", "\t", "\u0661", "\uff11",
        "+", "-", ".", ":",
    ):
        value = (
            BASE[:position]
            + character
            + BASE[position + 1:]
        )

        assert (
            outcome(old_timestamp, value)
            == outcome(new_timestamp, value)
        )

@pytest.mark.parametrize("value", [
    None, True, 123, b"timestamp",
    "", "2026-12-03",
    "2026-12-03T00:00:00Z",
    "2026-12-03T00:00:00.000000+01:00",
    "2026-12-03T00:00:00.000000-00:00",
    "2026-12-03T24:00:00.000000+00:00",
    "2026-12-03T00:60:00.000000+00:00",
    "2026-12-03T00:00:60.000000+00:00",
])
def test_invalid_timestamp_parity(value):
    assert (
        outcome(old_timestamp, value)
        == outcome(new_timestamp, value)
    )

def metadata_signature(item):
    return (
        item.granted_by,
        item.reason,
        item.description,
        item.created_at,
        item.expires_at,
        item.revoked_at,
        item.revoked_by,
        item.revoke_reason,
    )

@pytest.mark.parametrize("density", [
    1, 10, 100, 500, 1000, 2000,
])
def test_unique_metadata_parity(density):
    rows = []

    for index in range(density):
        created = NOW + timedelta(
            microseconds=index
        )

        expiration = (
            stamp(created + timedelta(days=1))
            if index % 3 == 0 else None
        )

        revoked = (
            stamp(created + timedelta(hours=1))
            if index % 5 == 0 else None
        )

        rows.append((
            ACTOR,
            f"Reason {index}",
            f"Description {index}",
            stamp(created),
            expiration,
            revoked,
            ACTOR if revoked else None,
            "Revocation" if revoked else None,
        ))

    assert tuple(
        map(metadata_signature, old_metadata(rows))
    ) == tuple(
        map(metadata_signature, new_metadata(rows))
    )

@pytest.mark.parametrize("position", range(8))
def test_corrupt_metadata_parity(position):
    row = [
        ACTOR, "Reason", "", BASE,
        None, None, None, None,
    ]

    row[position] = object()

    for function in (old_metadata, new_metadata):
        with pytest.raises(PermissionLifecycleError):
            function([tuple(row)])

def test_random_timestamp_parity():
    rng = random.Random(116413)

    for _ in range(5000):
        value = (
            f"{rng.randint(0, 9999):04d}-"
            f"{rng.randint(0, 15):02d}-"
            f"{rng.randint(0, 35):02d}T"
            f"{rng.randint(0, 26):02d}:"
            f"{rng.randint(0, 65):02d}:"
            f"{rng.randint(0, 65):02d}."
            f"{rng.randint(0, 999999):06d}+00:00"
        )

        assert (
            outcome(old_timestamp, value)
            == outcome(new_timestamp, value)
        )
