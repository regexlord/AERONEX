"""Central account identity validation for AERONEX."""

import re
import unicodedata

from fastapi import HTTPException


IDENTITY_POLICY_VERSION = "2.0.0"

MIN_USERNAME_LENGTH = 2
MAX_USERNAME_LENGTH = 64
MAX_RAW_USERNAME_LENGTH = 256

MAX_FULL_NAME_LENGTH = 150
MAX_DEPARTMENT_LENGTH = 100

_USERNAME_PATTERN = re.compile(
    r"[a-z0-9]+(?:[._-][a-z0-9]+)*",
    re.ASCII
)


def normalize_username(username):

    if not isinstance(username, str):
        raise HTTPException(400, "Invalid username")

    if len(username) > MAX_RAW_USERNAME_LENGTH:
        raise HTTPException(400, "Invalid username")

    if not username.isascii():
        raise HTTPException(400, "Invalid username")

    if any(
        ord(char) < 32 or ord(char) == 127
        for char in username
    ):
        raise HTTPException(400, "Invalid username")

    return username.strip().lower()


def validate_username(username):

    username = normalize_username(username)

    if not (
        MIN_USERNAME_LENGTH
        <= len(username)
        <= MAX_USERNAME_LENGTH
    ):
        raise HTTPException(400, "Invalid username")

    if not _USERNAME_PATTERN.fullmatch(username):
        raise HTTPException(400, "Invalid username")

    return username


def validate_profile_text(value, maximum, field):

    if not isinstance(value, str):
        raise HTTPException(400, "Invalid " + field)

    if len(value) > maximum:
        raise HTTPException(400, field + " too long")

    if any(
        unicodedata.category(char).startswith("C")
        for char in value
    ):
        raise HTTPException(400, "Invalid " + field)

    return value.strip()


def validate_full_name(value):

    return validate_profile_text(
        value,
        MAX_FULL_NAME_LENGTH,
        "Full name"
    )


def validate_department(value):

    return validate_profile_text(
        value,
        MAX_DEPARTMENT_LENGTH,
        "Department"
    )


def username_exists(connection, username):

    return connection.execute(
        "SELECT 1 FROM users WHERE LOWER(name)=?",
        (validate_username(username),)
    ).fetchone() is not None
