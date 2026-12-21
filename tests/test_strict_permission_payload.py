import json

from datetime import datetime, timezone

import pytest

from backend.permissions import (
    strict_permission_payload as module,
)

from backend.permissions.model import PermissionOrigin


ORIGINS = tuple(
    origin.value
    for origin in PermissionOrigin
)

SUBJECT = "12345678-1234-4234-8234-123456789abc"


def grant_payload(origin=ORIGINS[0]):

    return {
        "subject_id": SUBJECT,
        "scope": "record",
        "target": "2",
        "effect": "ALLOW",
        "origin": origin,
        "reason": "Engineering access requirement",
    }


def encode(payload):

    return json.dumps(
        payload,
        ensure_ascii=False,
    ).encode("utf-8")


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
@pytest.mark.parametrize(
    "scope,target",
    [
        ("record", "2"),
        ("branch", "ROOT"),
        ("category", "document"),
    ],
)
def test_valid_grant(
    origin,
    effect,
    scope,
    target,
):

    payload = grant_payload(origin)

    payload.update({
        "effect": effect,
        "scope": scope,
        "target": target,
    })

    result = module.decode_grant_payload(
        encode(payload)
    )

    assert result["subject_id"] == SUBJECT
    assert result["origin"] == origin
    assert result["effect"] == effect
    assert result["scope"] == scope
    assert result["target"] == target
    assert result["description"] == ""
    assert result["expires_at"] is None


@pytest.mark.parametrize(
    "field",
    sorted(module.REQUIRED_GRANT_FIELDS),
)
def test_missing_grant_field(field):

    payload = grant_payload()
    del payload[field]

    with pytest.raises(module.PayloadValidationError):

        module.decode_grant_payload(
            encode(payload)
        )


@pytest.mark.parametrize(
    "field",
    [
        "actor_id",
        "granted_by",
        "created_at",
        "revoked_at",
        "permission_id",
        "is_admin",
        "role",
        "unknown",
    ],
)
def test_unexpected_grant_field(field):

    payload = grant_payload()
    payload[field] = "untrusted"

    with pytest.raises(module.PayloadValidationError):

        module.decode_grant_payload(
            encode(payload)
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("subject_id", None),
        ("subject_id", 123),
        ("subject_id", "invalid"),
        ("subject_id", "00000000-0000-0000-0000-000000000000"),
        ("subject_id", SUBJECT.upper()),
        ("scope", True),
        ("scope", "unknown"),
        ("scope", "RECORD"),
        ("effect", "allow"),
        ("effect", "DENY "),
        ("effect", 1),
        ("origin", []),
        ("origin", "unknown"),
        ("target", 2),
        ("target", True),
        ("target", "002"),
        ("target", "+2"),
        ("target", "-1"),
        ("target", "0"),
        ("target", "9223372036854775808"),
        ("target", " 2"),
        ("target", "2 "),
        ("reason", ""),
        ("reason", "   "),
        ("reason", None),
        ("reason", True),
        ("reason", "a" * 2001),
        ("reason", "bad\x00reason"),
        ("description", None),
        ("description", []),
        ("description", "a" * 2001),
        ("description", "bad\x00description"),
    ],
)
def test_invalid_grant_values(
    field,
    value,
):

    payload = grant_payload()
    payload[field] = value

    with pytest.raises(module.PayloadValidationError):

        module.decode_grant_payload(
            encode(payload)
        )


@pytest.mark.parametrize(
    "scope,target",
    [
        ("category", "unknown"),
        ("category", "DOCUMENT"),
        ("branch", ""),
        ("branch", "root"),
        ("branch", "ROOT--A"),
        ("branch", "../ROOT"),
        ("branch", "A" * 513),
    ],
)
def test_invalid_scope_target(
    scope,
    target,
):

    payload = grant_payload()

    payload.update({
        "scope": scope,
        "target": target,
    })

    with pytest.raises(module.PayloadValidationError):

        module.decode_grant_payload(
            encode(payload)
        )


@pytest.mark.parametrize(
    "value",
    [
        "2030-01-02T03:04:05Z",
        "2030-01-02T03:04:05+00:00",
        "2030-01-02T03:04:05.123456Z",
        "2030-01-02T03:04:05.1+00:00",
    ],
)
def test_valid_expiration(value):

    payload = grant_payload()
    payload["expires_at"] = value

    result = module.decode_grant_payload(
        encode(payload)
    )

    expected = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    assert result["expires_at"] == expected
    assert result["expires_at"].tzinfo is timezone.utc


@pytest.mark.parametrize(
    "value",
    [
        0,
        True,
        [],
        {},
        "",
        "2030-01-02",
        "2030-01-02T03:04:05",
        "2030-01-02 03:04:05Z",
        "2030-01-02T03:04:05+03:00",
        "2030-01-02T03:04:05-00:00",
        "2030-01-02T03:04:05z",
        "2030-02-30T03:04:05Z",
        "2030-01-02T25:04:05Z",
        "2030-01-02T03:60:05Z",
        "2030-01-02T03:04:60Z",
        "2030-01-02T03:04:05.1234567Z",
        " 2030-01-02T03:04:05Z",
        "2030-01-02T03:04:05Z ",
    ],
)
def test_invalid_expiration(value):

    payload = grant_payload()
    payload["expires_at"] = value

    with pytest.raises(module.PayloadValidationError):

        module.decode_grant_payload(
            encode(payload)
        )


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"null",
        b"true",
        b"[]",
        b"123",
        b'"text"',
        b"{",
        b'{"x":1,"x":2}',
        b'{"x":{"y":1,"y":2}}',
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b'{"x":-Infinity}',
        b'{"x":"\xff"}',
        b"\xef\xbb\xbf{}",
        b"{}{}",
        b" " * 16385,
        b"[" * 2000 + b"]" * 2000,
    ],
)
def test_invalid_json(raw):

    with pytest.raises(module.PayloadValidationError):

        module.decode_json_object(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "{}",
        None,
        bytearray(b"{}"),
        memoryview(b"{}"),
    ],
)
def test_nonbytes_json(raw):

    with pytest.raises(module.PayloadValidationError):

        module.decode_json_object(raw)


def test_payload_size_boundary():

    raw = b"{}" + b" " * (
        module.MAX_PAYLOAD_BYTES - 2
    )

    assert module.decode_json_object(raw) == {}

    with pytest.raises(module.PayloadValidationError):

        module.decode_json_object(raw + b" ")


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "permission_id",
    [1, 2, 2**63 - 1],
)
def test_valid_revocation(
    origin,
    permission_id,
):

    result = module.decode_revoke_payload(
        encode({
            "origin": origin,
            "reason": "Access no longer required",
        }),
        permission_id,
    )

    assert result["permission_id"] == permission_id
    assert result["origin"] == origin
    assert result["reason"] == "Access no longer required"


@pytest.mark.parametrize(
    "permission_id",
    [
        0,
        -1,
        True,
        False,
        "2",
        2.0,
        None,
        2**63,
    ],
)
def test_invalid_revocation_identity(permission_id):

    with pytest.raises(module.PayloadValidationError):

        module.decode_revoke_payload(
            encode({
                "origin": ORIGINS[0],
                "reason": "Valid reason",
            }),
            permission_id,
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("origin", None),
        ("origin", "unknown"),
        ("reason", ""),
        ("reason", " "),
        ("reason", 123),
        ("reason", "a" * 2001),
        ("actor_id", SUBJECT),
        ("permission_id", 2),
        ("revoked_by", SUBJECT),
        ("revoked_at", "2030-01-01T00:00:00Z"),
    ],
)
def test_invalid_revocation_payload(
    field,
    value,
):

    payload = {
        "origin": ORIGINS[0],
        "reason": "Valid reason",
    }

    payload[field] = value

    with pytest.raises(module.PayloadValidationError):

        module.decode_revoke_payload(
            encode(payload),
            2,
        )


@pytest.mark.parametrize(
    "field",
    ["origin", "reason"],
)
def test_missing_revocation_field(field):

    payload = {
        "origin": ORIGINS[0],
        "reason": "Valid reason",
    }

    del payload[field]

    with pytest.raises(module.PayloadValidationError):

        module.decode_revoke_payload(
            encode(payload),
            2,
        )


def test_explicit_null_expiration():

    payload = grant_payload()
    payload["expires_at"] = None

    assert module.decode_grant_payload(
        encode(payload)
    )["expires_at"] is None


def test_payload_not_mutated():

    payload = grant_payload()

    original = payload.copy()

    module.validate_grant_payload(payload)

    assert payload == original


def test_error_redaction():

    payload = grant_payload()

    payload["subject_id"] = (
        "private-sensitive-internal-value"
    )

    with pytest.raises(
        module.PayloadValidationError
    ) as error:

        module.decode_grant_payload(
            encode(payload)
        )

    assert str(error.value) == (
        "Invalid permission payload"
    )

    assert "private-sensitive" not in str(error.value)
