"""Central password security policy for AERONEX."""

import hashlib
import hmac
import secrets

from fastapi import HTTPException


PASSWORD_POLICY_VERSION = "1.0.0"

MIN_NEW_PASSWORD_LENGTH = 15
MAX_PASSWORD_LENGTH = 128

PBKDF2_ITERATIONS = 600000
SALT_BYTES = 16
DIGEST_BYTES = 32

DISABLED_DIGEST = "!disabled"


def validate_new_password(password):

    if not isinstance(password, str):
        raise HTTPException(400, "Invalid password")

    if len(password) < MIN_NEW_PASSWORD_LENGTH:
        raise HTTPException(400, "Password too short")

    if len(password) > MAX_PASSWORD_LENGTH:
        raise HTTPException(400, "Password too long")

    try:
        password.encode("utf-8")
    except UnicodeError:
        raise HTTPException(400, "Invalid password")

    return password


def validate_login_password(password):

    if not isinstance(password, str):
        raise HTTPException(401)

    if len(password) > MAX_PASSWORD_LENGTH:
        raise HTTPException(401)

    try:
        password.encode("utf-8")
    except UnicodeError:
        raise HTTPException(401)

    return password


def digest(password, salt):

    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        PBKDF2_ITERATIONS,
        dklen=DIGEST_BYTES
    ).hex()


_DUMMY_SALT = secrets.token_hex(SALT_BYTES)

_DUMMY_DIGEST = digest(
    secrets.token_urlsafe(32),
    _DUMMY_SALT
)


def dummy_password_verification(password):

    hmac.compare_digest(
        _DUMMY_DIGEST,
        digest(password, _DUMMY_SALT)
    )

    return False



def prepare_new_credentials(password):
    """Validate and derive credentials before a write transaction."""

    validate_new_password(password)

    salt = secrets.token_hex(SALT_BYTES)

    return salt, digest(password, salt)
