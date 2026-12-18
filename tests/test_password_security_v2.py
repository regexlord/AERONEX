import hashlib

import pytest

from fastapi import HTTPException

from backend.authentication import passwords


pytestmark = [
    pytest.mark.unit,
    pytest.mark.security
]


@pytest.mark.parametrize("length", [
    15, 16, 32, 64, 127, 128
])
def test_valid_new_password_lengths(length):

    value = "a" * length

    assert passwords.validate_new_password(value) == value


@pytest.mark.parametrize("length", [
    0, 1, 7, 8, 12, 14, 129, 256, 1024
])
def test_invalid_new_password_lengths(length):

    with pytest.raises(HTTPException) as error:

        passwords.validate_new_password("a" * length)

    assert error.value.status_code == 400


@pytest.mark.parametrize("value", [
    None, 123, True, [], {}, b"password"
])
def test_invalid_new_password_types(value):

    with pytest.raises(HTTPException) as error:

        passwords.validate_new_password(value)

    assert error.value.status_code == 400


@pytest.mark.parametrize("length", [
    8, 12, 14, 15, 64, 128
])
def test_legacy_login_password_lengths(length):

    value = "a" * length

    assert passwords.validate_login_password(value) == value


@pytest.mark.parametrize("length", [
    129, 256, 1024
])
def test_oversized_login_password(length):

    with pytest.raises(HTTPException) as error:

        passwords.validate_login_password("a" * length)

    assert error.value.status_code == 401


@pytest.mark.parametrize("value", [
    None, 123, True, [], {}, b"password"
])
def test_invalid_login_password_types(value):

    with pytest.raises(HTTPException) as error:

        passwords.validate_login_password(value)

    assert error.value.status_code == 401


@pytest.mark.parametrize("value", [
    "Synthetic-Password-123",
    "Unicode-Sifre-\u015e\u0131\u011f-12345",
    "  Synthetic password  ",
    "\u5bc6\u78bc" * 10,
    "\U0001f512" * 15
])
def test_password_preserves_original_value(value):

    assert passwords.validate_new_password(value) == value
    assert passwords.validate_login_password(value) == value


@pytest.mark.parametrize("validator,status", [
    (passwords.validate_new_password, 400),
    (passwords.validate_login_password, 401)
])
def test_invalid_unicode_rejected(validator, status):

    with pytest.raises(HTTPException) as error:

        validator("Synthetic-password-" + chr(0xD800))

    assert error.value.status_code == status


def test_password_policy_constants():

    assert passwords.MIN_NEW_PASSWORD_LENGTH == 15
    assert passwords.MAX_PASSWORD_LENGTH == 128
    assert passwords.PBKDF2_ITERATIONS == 600000
    assert passwords.SALT_BYTES == 16
    assert passwords.DIGEST_BYTES == 32


def test_legacy_digest_compatibility():

    value = "Synthetic-legacy-password"
    salt = "0123456789abcdef0123456789abcdef"

    expected = hashlib.pbkdf2_hmac(
        "sha256",
        value.encode("utf-8"),
        bytes.fromhex(salt),
        600000
    ).hex()

    assert passwords.digest(value, salt) == expected


def test_digest_is_deterministic():

    value = "Synthetic-password-123"
    salt = "0123456789abcdef0123456789abcdef"

    assert passwords.digest(value, salt) == passwords.digest(
        value, salt
    )


def test_different_salts_produce_different_hashes():

    value = "Synthetic-password-123"

    assert passwords.digest(
        value, "00" * 16
    ) != passwords.digest(
        value, "01" * 16
    )


def test_different_passwords_produce_different_hashes():

    salt = "00" * 16

    assert passwords.digest(
        "Synthetic-password-A", salt
    ) != passwords.digest(
        "Synthetic-password-B", salt
    )


def test_digest_format():

    result = passwords.digest(
        "Synthetic-password-123",
        "00" * 16
    )

    assert len(result) == 64
    assert len(bytes.fromhex(result)) == 32


def test_dummy_verification_rejects_password():

    assert passwords.dummy_password_verification(
        "Synthetic-invalid-password"
    ) is False


def test_dummy_verification_performs_hash(monkeypatch):

    calls = []

    def fake_digest(password, salt):

        calls.append((password, salt))

        return "00" * 32

    monkeypatch.setattr(
        passwords, "digest", fake_digest
    )

    result = passwords.dummy_password_verification(
        "Synthetic-invalid-password"
    )

    assert result is False
    assert len(calls) == 1
    assert calls[0][0] == "Synthetic-invalid-password"
    assert len(bytes.fromhex(calls[0][1])) == 16


def test_authentication_uses_central_digest():

    from backend.authentication import auth

    assert auth.digest is passwords.digest
