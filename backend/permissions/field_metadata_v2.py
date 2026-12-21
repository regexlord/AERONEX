"""Request-local field-level metadata validation.

All fields remain validated.
No cross-request cache or database access.
"""

from dataclasses import dataclass
from datetime import datetime
import re

from backend.permissions.departments import (
    validate_identity,
    validate_description,
    normalize_utc,
)
from backend.permissions.permission_metadata import (
    validate_reason,
    PermissionStatus,
)
from backend.permissions.metadata_validation import (
    canonical_metadata_key,
)
from backend.permissions.permission_lifecycle import (
    PermissionLifecycleError,
    timestamp,
)

FIELD_METADATA_VERSION = "2.0.0"

ASCII_FORBIDDEN = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f]"
)


@dataclass(frozen=True, slots=True)
class ValidatedMetadata:
    granted_by: str
    reason: str
    description: str
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    revoked_by: str | None
    revoke_reason: str | None


def validate_text(value, *, required=False):
    if type(value) is not str:
        raise ValueError("Invalid metadata text")

    if len(value) > 2000:
        raise ValueError("Metadata text too long")

    if value.isascii():
        if ASCII_FORBIDDEN.search(value):
            raise ValueError("Invalid metadata characters")

        normalized = value.strip()

    else:
        normalized = validate_description(value)

    if normalized != value:
        raise ValueError("Noncanonical metadata text")

    if required and not normalized:
        raise ValueError("Metadata reason required")

    return value


def validate_timestamp(value):
    if type(value) is not str:
        raise ValueError("Invalid timestamp type")

    parsed = normalize_utc(
        datetime.fromisoformat(value)
    )

    if timestamp(parsed) != value:
        raise ValueError("Noncanonical timestamp")

    return parsed


def validate_field_metadata_batch(rows):
    if type(rows) not in (tuple, list):
        raise PermissionLifecycleError(
            "Invalid metadata collection"
        )

    identities = {}
    reasons = {}
    descriptions = {}
    timestamps = {}
    complete = {}
    result = []

    def cached(cache, value, validator):
        if value not in cache:
            cache[value] = validator(value)
        return cache[value]

    def reason_validator(value):
        return validate_text(value, required=True)

    def optional_timestamp(value):
        if value is None:
            return None
        return cached(
            timestamps, value, validate_timestamp
        )

    try:
        for row in rows:
            if (
                type(row) not in (tuple, list)
                or len(row) != 8
            ):
                raise PermissionLifecycleError(
                    "Invalid metadata row"
                )

            key = tuple(row)

            if (
                type(key[0]) is not str
                or type(key[1]) is not str
                or type(key[2]) is not str
                or type(key[3]) is not str
                or (key[4] is not None and type(key[4]) is not str)
                or (key[5] is not None and type(key[5]) is not str)
                or (key[6] is not None and type(key[6]) is not str)
                or (key[7] is not None and type(key[7]) is not str)
            ):
                raise PermissionLifecycleError(
                    "Invalid metadata field type"
                )

            if key in complete:
                result.append(complete[key])
                continue

            actor = cached(
                identities, key[0], validate_identity
            )

            reason = cached(
                reasons, key[1], reason_validator
            )

            description = cached(
                descriptions, key[2], validate_text
            )

            created = cached(
                timestamps, key[3], validate_timestamp
            )

            expiration = optional_timestamp(key[4])
            revoked = optional_timestamp(key[5])

            if expiration is not None:
                if expiration <= created:
                    raise ValueError(
                        "Invalid expiration"
                    )

            revoked_by = key[6]
            revoke_reason = key[7]

            present = (
                revoked is not None,
                revoked_by is not None,
                revoke_reason is not None,
            )

            if any(present) and not all(present):
                raise ValueError(
                    "Incomplete revocation metadata"
                )

            if all(present):
                revoked_by = cached(
                    identities,
                    revoked_by,
                    validate_identity,
                )

                revoke_reason = cached(
                    reasons,
                    revoke_reason,
                    reason_validator,
                )

                if revoked < created:
                    raise ValueError(
                        "Revocation before creation"
                    )

            item = ValidatedMetadata(
                actor,
                reason,
                description,
                created,
                expiration,
                revoked,
                revoked_by,
                revoke_reason,
            )

            complete[key] = item
            result.append(item)

        return tuple(result)

    except (ValueError, TypeError, OverflowError) as exc:
        raise PermissionLifecycleError(
            "Corrupt field metadata"
        ) from exc


def field_permission_status(metadata, *, now):
    if type(metadata) is not ValidatedMetadata:
        raise ValueError("Invalid validated metadata")

    current = normalize_utc(now)

    if (
        metadata.revoked_at is not None
        and current >= metadata.revoked_at
    ):
        return PermissionStatus.REVOKED

    if current < metadata.created_at:
        return PermissionStatus.PENDING

    if (
        metadata.expires_at is not None
        and current >= metadata.expires_at
    ):
        return PermissionStatus.EXPIRED

    return PermissionStatus.ACTIVE


def permission_statuses_at(rows, *, now):
    """Evaluate validated metadata at one normalized instant."""

    if type(rows) not in (tuple, list):
        raise ValueError("Invalid metadata collection")

    current = normalize_utc(now)
    result = []
    cache = {}

    for metadata in rows:
        if type(metadata) is not ValidatedMetadata:
            raise ValueError("Invalid validated metadata")

        key = (
            metadata.created_at,
            metadata.expires_at,
            metadata.revoked_at,
        )

        if key not in cache:
            if (
                metadata.revoked_at is not None
                and current >= metadata.revoked_at
            ):
                status = PermissionStatus.REVOKED

            elif current < metadata.created_at:
                status = PermissionStatus.PENDING

            elif (
                metadata.expires_at is not None
                and current >= metadata.expires_at
            ):
                status = PermissionStatus.EXPIRED

            else:
                status = PermissionStatus.ACTIVE

            cache[key] = status

        result.append(cache[key])

    return tuple(result)
