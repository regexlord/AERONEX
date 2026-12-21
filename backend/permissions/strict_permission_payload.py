"""Strict candidate permission request payload validation.

No production registration.
No database mutations.
No client-controlled actor identity.
"""

import json
import re

from datetime import datetime, timezone

from backend.permissions.departments import (
    validate_identity,
    validate_description,
)

from backend.permissions.permission_metadata import (
    validate_reason,
)

from backend.permissions.http_permission_adapters import (
    parse_permission_rule,
    parse_permission_origin,
)

from backend.permissions.permission_lifecycle import (
    validate_permission_id,
)

from backend.permissions.individual_permission_repository import (
    validate_rule_target,
)

from backend.permissions.model import (
    PermissionRule,
    PermissionOrigin,
)

PAYLOAD_VALIDATION_VERSION = "1.0.0"

MAX_PAYLOAD_BYTES = 16384

REQUIRED_GRANT_FIELDS = frozenset({
    "subject_id",
    "scope",
    "target",
    "effect",
    "origin",
    "reason",
})

OPTIONAL_GRANT_FIELDS = frozenset({
    "description",
    "expires_at",
})

REVOKE_FIELDS = frozenset({
    "origin",
    "reason",
})

UTC_PATTERN = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?"
    r"(?:Z|\+00:00)",
    re.ASCII,
)


class PayloadValidationError(ValueError):
    pass


def invalid_payload():
    raise PayloadValidationError(
        "Invalid permission payload"
    )


def reject_duplicate_keys(pairs):

    result = {}

    for key, value in pairs:

        if key in result:
            invalid_payload()

        result[key] = value

    return result


def reject_constant(value):
    invalid_payload()


def decode_json_object(raw):

    if type(raw) is not bytes:
        invalid_payload()

    if not 0 < len(raw) <= MAX_PAYLOAD_BYTES:
        invalid_payload()

    try:

        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )

    except (
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
    ):
        invalid_payload()

    if type(value) is not dict:
        invalid_payload()

    return value


def validate_fields(
    payload,
    required,
    optional=frozenset(),
):

    if type(payload) is not dict:
        invalid_payload()

    if any(type(key) is not str for key in payload):
        invalid_payload()

    keys = frozenset(payload)

    if not required.issubset(keys):
        invalid_payload()

    if not keys.issubset(required | optional):
        invalid_payload()


def parse_expiration(value):

    if value is None:
        return None

    if type(value) is not str:
        invalid_payload()

    if UTC_PATTERN.fullmatch(value) is None:
        invalid_payload()

    try:

        result = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        return result.astimezone(timezone.utc)

    except (ValueError, TypeError, OverflowError):
        invalid_payload()


def validate_grant_payload(payload):

    validate_fields(
        payload,
        REQUIRED_GRANT_FIELDS,
        OPTIONAL_GRANT_FIELDS,
    )

    try:

        subject_id = payload["subject_id"]

        validate_identity(subject_id)

        rule = parse_permission_rule(
            payload["scope"],
            payload["target"],
            payload["effect"],
            payload["origin"],
        )

        # Individual and department rules share the
        # same canonical target syntax. Validate a
        # syntax-only individual projection.
        syntax_rule = PermissionRule(
            scope=rule.scope,
            target=rule.target,
            effect=rule.effect,
            origin=PermissionOrigin.INDIVIDUAL,
        )

        validate_rule_target(syntax_rule)

        reason = validate_reason(
            payload["reason"]
        )

        description = validate_description(
            payload.get("description", "")
        )

        expiration = parse_expiration(
            payload.get("expires_at")
        )

        return {
            "subject_id": subject_id,
            "scope": rule.scope.value,
            "target": rule.target,
            "effect": rule.effect.value,
            "origin": rule.origin.value,
            "reason": reason,
            "description": description,
            "expires_at": expiration,
        }

    except (
        ValueError,
        TypeError,
        OverflowError,
    ):
        invalid_payload()


def validate_revoke_payload(
    payload,
    permission_id,
):

    validate_fields(
        payload,
        REVOKE_FIELDS,
    )

    try:

        validate_permission_id(permission_id)

        origin = parse_permission_origin(
            payload["origin"]
        )

        reason = validate_reason(
            payload["reason"]
        )

        return {
            "permission_id": permission_id,
            "origin": origin.value,
            "reason": reason,
        }

    except (
        ValueError,
        TypeError,
        OverflowError,
    ):
        invalid_payload()


def decode_grant_payload(raw):

    return validate_grant_payload(
        decode_json_object(raw)
    )


def decode_revoke_payload(
    raw,
    permission_id,
):

    return validate_revoke_payload(
        decode_json_object(raw),
        permission_id,
    )
