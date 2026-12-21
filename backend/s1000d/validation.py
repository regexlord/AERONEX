import re

from backend.s1000d.dmc import build_dmc


def validate_issue_number(value):
    if not isinstance(value, str):
        raise ValueError("Invalid issue number")

    if not re.fullmatch(r"[0-9]{3}", value):
        raise ValueError("Invalid issue number")

    return value


def validate_in_work(value):
    if not isinstance(value, str):
        raise ValueError("Invalid in-work number")

    if not re.fullmatch(r"[0-9]{2}", value):
        raise ValueError("Invalid in-work number")

    return value


def validate_language(value):
    if not isinstance(value, str):
        raise ValueError("Invalid language code")

    value = value.lower()

    if not re.fullmatch(r"[a-z]{2}", value):
        raise ValueError("Invalid language code")

    return value


def validate_country(value):
    if not isinstance(value, str):
        raise ValueError("Invalid country code")

    value = value.upper()

    if not re.fullmatch(r"[A-Z]{2}", value):
        raise ValueError("Invalid country code")

    return value


def validate_identity(identity):
    build_dmc(identity.dmc)
    validate_issue_number(identity.issue_number)
    validate_in_work(identity.in_work)
    validate_language(identity.language)
    validate_country(identity.country)

    return True
