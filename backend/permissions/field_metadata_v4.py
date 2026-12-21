"""Request-local field-level metadata validation.

All fields remain validated.
No cross-request cache or database access.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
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

FIELD_METADATA_VERSION = "4.0.0"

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



CANONICAL_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T"
    r"[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"\.[0-9]{6}\+00:00"
)


def validate_timestamp(value):
    if type(value) is not str:
        raise ValueError("Invalid timestamp type")

    if (
        len(value) != 32
        or not value.isascii()
        or value[4] != "-"
        or value[7] != "-"
        or value[10] != "T"
        or value[13] != ":"
        or value[16] != ":"
        or value[19] != "."
        or value[26:] != "+00:00"
    ):
        raise ValueError("Noncanonical timestamp")

    digits = (
        value[:4]
        + value[5:7]
        + value[8:10]
        + value[11:13]
        + value[14:16]
        + value[17:19]
        + value[20:26]
    )

    if not digits.isdigit():
        raise ValueError("Noncanonical timestamp")

    parsed = datetime.fromisoformat(value)

    if parsed.tzinfo is not timezone.utc:
        raise ValueError("Invalid UTC timestamp")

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

            (
                actor,
                reason,
                description,
                created_raw,
                expires_raw,
                revoked_raw,
                revoked_by,
                revoke_reason,
            ) = key

            if (
                type(actor) is not str
                or type(reason) is not str
                or type(description) is not str
                or type(created_raw) is not str
                or (
                    expires_raw is not None
                    and type(expires_raw) is not str
                )
                or (
                    revoked_raw is not None
                    and type(revoked_raw) is not str
                )
                or (
                    revoked_by is not None
                    and type(revoked_by) is not str
                )
                or (
                    revoke_reason is not None
                    and type(revoke_reason) is not str
                )
            ):
                raise PermissionLifecycleError(
                    "Invalid metadata field type"
                )

            item = complete.get(key)

            if item is not None:
                result.append(item)
                continue

            if actor not in identities:
                identities[actor] = validate_identity(actor)

            if reason not in reasons:
                reasons[reason] = validate_text(
                    reason, required=True
                )

            if description not in descriptions:
                descriptions[description] = validate_text(
                    description
                )

            if created_raw not in timestamps:
                timestamps[created_raw] = validate_timestamp(
                    created_raw
                )

            created = timestamps[created_raw]
            expiration = None
            revoked = None

            if expires_raw is not None:
                if expires_raw not in timestamps:
                    timestamps[expires_raw] = validate_timestamp(
                        expires_raw
                    )

                expiration = timestamps[expires_raw]

                if expiration <= created:
                    raise ValueError("Invalid expiration")

            if revoked_raw is None:
                if (
                    revoked_by is not None
                    or revoke_reason is not None
                ):
                    raise ValueError(
                        "Incomplete revocation metadata"
                    )

            else:
                if (
                    revoked_by is None
                    or revoke_reason is None
                ):
                    raise ValueError(
                        "Incomplete revocation metadata"
                    )

                if revoked_raw not in timestamps:
                    timestamps[revoked_raw] = validate_timestamp(
                        revoked_raw
                    )

                revoked = timestamps[revoked_raw]

                if revoked_by not in identities:
                    identities[revoked_by] = validate_identity(
                        revoked_by
                    )

                if revoke_reason not in reasons:
                    reasons[revoke_reason] = validate_text(
                        revoke_reason,
                        required=True,
                    )

                if revoked < created:
                    raise ValueError(
                        "Revocation before creation"
                    )

            item = ValidatedMetadata(
                identities[actor],
                reasons[reason],
                descriptions[description],
                created,
                expiration,
                revoked,
                (
                    identities[revoked_by]
                    if revoked_by is not None
                    else None
                ),
                (
                    reasons[revoke_reason]
                    if revoke_reason is not None
                    else None
                ),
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
