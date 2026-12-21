from datetime import datetime, timezone, timedelta
from dataclasses import FrozenInstanceError
from uuid import uuid4

import pytest

from backend.permissions.batch_metadata import (
    decode_permission_metadata,
)

from backend.permissions.permission_lifecycle import (
    PermissionLifecycleError,
)

from backend.permissions.permission_metadata import (
    permission_status,
    PermissionStatus,
)

from backend.permissions.metadata_validation import (
    canonical_metadata_key,
    validate_metadata_batch,
)

from backend.permissions import metadata_validation

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)

CREATED = NOW - timedelta(days=2)
EXPIRED = NOW - timedelta(days=1)
FUTURE = NOW + timedelta(days=1)

ACTOR = str(uuid4())
REVOKER = str(uuid4())


def stamp(value):
    return value.isoformat(timespec="microseconds")


def make_row(mode="active"):

    row = [
        ACTOR,
        "Permission validation test",
        "Synthetic metadata",
        stamp(CREATED),
        None,
        None,
        None,
        None,
    ]

    if mode == "expired":
        row[4] = stamp(EXPIRED)

    elif mode == "temporary":
        row[4] = stamp(FUTURE)

    elif mode == "revoked":
        row[5] = stamp(EXPIRED)
        row[6] = REVOKER
        row[7] = "Test revocation"

    elif mode == "pending":
        row[3] = stamp(FUTURE)

    return tuple(row)


@pytest.mark.parametrize(
    "mode",
    (
        "active",
        "expired",
        "temporary",
        "revoked",
        "pending",
    ),
)
@pytest.mark.parametrize(
    "density",
    (1, 10, 100, 500, 1000),
)
def test_reference_equivalence(mode, density):

    rows = [make_row(mode)] * density

    expected = tuple(
        decode_permission_metadata(row)
        for row in rows
    )

    actual = validate_metadata_batch(rows)

    assert actual == expected
    assert len(actual) == density


@pytest.mark.parametrize(
    "density",
    (1, 10, 100, 500, 1000),
)
def test_identical_rows_decoded_once(
    monkeypatch, density
):

    original = (
        metadata_validation.decode_permission_metadata
    )

    calls = []

    def tracked(row):

        calls.append(row)
        return original(row)

    monkeypatch.setattr(
        metadata_validation,
        "decode_permission_metadata",
        tracked,
    )

    rows = [make_row()] * density

    result = validate_metadata_batch(rows)

    assert len(result) == density
    assert len(calls) == 1

    assert all(
        value is result[0]
        for value in result
    )


@pytest.mark.parametrize(
    "density",
    (5, 10, 100, 500, 1000),
)
def test_mixed_metadata_deduplication(
    monkeypatch, density
):

    original = (
        metadata_validation.decode_permission_metadata
    )

    calls = []

    def tracked(row):

        calls.append(row)
        return original(row)

    monkeypatch.setattr(
        metadata_validation,
        "decode_permission_metadata",
        tracked,
    )

    modes = (
        "active",
        "expired",
        "temporary",
        "revoked",
        "pending",
    )

    rows = [
        make_row(modes[index % len(modes)])
        for index in range(density)
    ]

    actual = validate_metadata_batch(rows)

    expected = tuple(
        original(row)
        for row in rows
    )

    assert actual == expected
    assert len(calls) == 5


@pytest.mark.parametrize(
    "density",
    (1, 10, 100, 500),
)
def test_unique_metadata_not_merged(
    monkeypatch, density
):

    original = (
        metadata_validation.decode_permission_metadata
    )

    calls = []

    def tracked(row):

        calls.append(row)
        return original(row)

    monkeypatch.setattr(
        metadata_validation,
        "decode_permission_metadata",
        tracked,
    )

    rows = []

    for index in range(density):

        row = list(make_row())
        row[2] = "Unique description " + str(index)

        rows.append(tuple(row))

    actual = validate_metadata_batch(rows)

    assert len(actual) == density
    assert len(calls) == density

    assert actual == tuple(
        original(row)
        for row in rows
    )


@pytest.mark.parametrize(
    "index,value",
    (
        (0, None),
        (0, ""),
        (0, "invalid"),
        (0, True),
        (0, 1),
        (1, ""),
        (1, " "),
        (1, "bad\x00reason"),
        (1, "bad\u200breason"),
        (1, None),
        (1, False),
        (2, None),
        (2, "bad\x00description"),
        (2, "bad\u200bdescription"),
        (2, []),
        (3, ""),
        (3, "invalid"),
        (3, "2026-11-30T00:00:00"),
        (3, "2026-11-30T00:00:00+00:00"),
        (3, "2026-11-30T01:00:00.000000+01:00"),
        (3, 1),
        (4, True),
        (4, "invalid"),
        (4, "2026-11-29T00:00:00.000000+00:00"),
        (5, stamp(EXPIRED)),
        (5, 1),
        (6, "invalid"),
        (6, REVOKER),
        (7, "Incomplete revocation"),
        (7, False),
    ),
)
@pytest.mark.parametrize(
    "position",
    ("first", "middle", "last"),
)
def test_corrupt_metadata_rejected(
    index, value, position
):

    invalid = list(make_row())
    invalid[index] = value

    good = make_row()

    if position == "first":
        rows = [invalid, good, good]

    elif position == "middle":
        rows = [good, invalid, good]

    else:
        rows = [good, good, invalid]

    with pytest.raises(PermissionLifecycleError):

        validate_metadata_batch(rows)


@pytest.mark.parametrize(
    "length",
    (0, 1, 4, 7, 9, 20),
)
def test_invalid_row_length(length):

    with pytest.raises(PermissionLifecycleError):

        validate_metadata_batch(
            [[None] * length]
        )


@pytest.mark.parametrize(
    "value",
    (None, 1, True, "", b"", {}, set()),
)
def test_invalid_collection(value):

    with pytest.raises(PermissionLifecycleError):

        validate_metadata_batch(value)


@pytest.mark.parametrize(
    "value",
    (None, 1, True, "", b"", {}, set()),
)
def test_invalid_row_type(value):

    with pytest.raises(PermissionLifecycleError):

        canonical_metadata_key(value)


def test_empty_batch():

    assert validate_metadata_batch([]) == ()
    assert validate_metadata_batch(()) == ()


def test_list_and_tuple_equivalence():

    row = make_row()

    result = validate_metadata_batch(
        [row, list(row)]
    )

    assert result[0] is result[1]


def test_string_subclass_rejected():

    class CustomString(str):
        pass

    row = list(make_row())

    row[1] = CustomString(row[1])

    with pytest.raises(PermissionLifecycleError):

        validate_metadata_batch([row])


def test_metadata_is_immutable():

    result = validate_metadata_batch(
        [make_row(), make_row()]
    )

    assert result[0] is result[1]

    with pytest.raises(
        (FrozenInstanceError, AttributeError)
    ):

        result[0].reason = "Modified"


def test_no_cross_batch_cache(monkeypatch):

    original = (
        metadata_validation.decode_permission_metadata
    )

    calls = []

    def tracked(row):

        calls.append(row)
        return original(row)

    monkeypatch.setattr(
        metadata_validation,
        "decode_permission_metadata",
        tracked,
    )

    rows = [make_row()] * 100

    first = validate_metadata_batch(rows)
    second = validate_metadata_batch(rows)

    assert first == second
    assert first[0] is not second[0]
    assert len(calls) == 2


def test_failed_batch_does_not_poison_next_batch():

    valid = make_row()

    invalid = list(valid)
    invalid[1] = ""

    with pytest.raises(PermissionLifecycleError):

        validate_metadata_batch(
            [valid, valid, invalid]
        )

    assert validate_metadata_batch(
        [valid]
    ) == (
        decode_permission_metadata(valid),
    )


def test_expiration_boundary():

    metadata = validate_metadata_batch(
        [make_row("temporary")]
    )[0]

    assert permission_status(
        metadata,
        now=FUTURE - timedelta(microseconds=1),
    ) is PermissionStatus.ACTIVE

    assert permission_status(
        metadata,
        now=FUTURE,
    ) is PermissionStatus.EXPIRED


def test_pending_boundary():

    metadata = validate_metadata_batch(
        [make_row("pending")]
    )[0]

    assert permission_status(
        metadata,
        now=FUTURE - timedelta(microseconds=1),
    ) is PermissionStatus.PENDING

    assert permission_status(
        metadata,
        now=FUTURE,
    ) is PermissionStatus.ACTIVE


def test_revocation_not_cached_as_active():

    active = make_row("active")
    revoked = make_row("revoked")

    result = validate_metadata_batch(
        [active, revoked, active, revoked]
    )

    assert result[0] is result[2]
    assert result[1] is result[3]
    assert result[0] is not result[1]

    assert permission_status(
        result[0], now=NOW
    ) is PermissionStatus.ACTIVE

    assert permission_status(
        result[1], now=NOW
    ) is PermissionStatus.REVOKED


def test_all_fields_contribute_to_key():

    original = make_row()

    replacements = {
        0: str(uuid4()),
        1: "Different reason",
        2: "Different description",
        3: stamp(CREATED - timedelta(days=1)),
        4: stamp(FUTURE),
    }

    rows = [original]

    for index, value in replacements.items():

        row = list(original)
        row[index] = value

        rows.append(tuple(row))

    revoked = make_row("revoked")
    rows.append(revoked)

    for index, value in (
        (5, stamp(NOW)),
        (6, str(uuid4())),
        (7, "Different revocation reason"),
    ):

        row = list(revoked)
        row[index] = value

        rows.append(tuple(row))

    keys = [
        canonical_metadata_key(row)
        for row in rows
    ]

    assert len(set(keys)) == len(rows)

    actual = validate_metadata_batch(rows)

    assert actual == tuple(
        decode_permission_metadata(row)
        for row in rows
    )


def test_input_order_preserved():

    rows = [
        make_row("revoked"),
        make_row("active"),
        make_row("pending"),
        make_row("active"),
        make_row("expired"),
    ]

    assert validate_metadata_batch(rows) == tuple(
        decode_permission_metadata(row)
        for row in rows
    )
