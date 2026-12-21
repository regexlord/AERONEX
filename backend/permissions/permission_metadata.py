"""Shared candidate permission metadata and lifecycle model.

Pure domain logic. No database access, session authorization,
production integration or schema migration.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum

from backend.permissions.departments import (
    validate_identity,
    validate_description,
    normalize_utc,
)

PERMISSION_METADATA_VERSION = "1.0.0"


class PermissionStatus(str, Enum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


def validate_reason(value):
    result = validate_description(value)

    if not result:
        raise ValueError("Permission reason required")

    return result


@dataclass(frozen=True, slots=True)
class PermissionMetadata:
    granted_by: str
    reason: str
    description: str
    created_at: datetime
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    revoked_by: str | None = None
    revoke_reason: str | None = None

    def __post_init__(self):
        validate_identity(self.granted_by)

        if self.reason != validate_reason(self.reason):
            raise ValueError("Noncanonical reason")

        if self.description != validate_description(
            self.description
        ):
            raise ValueError("Noncanonical description")

        created = normalize_utc(self.created_at)

        expiration = (
            None if self.expires_at is None
            else normalize_utc(self.expires_at)
        )

        if expiration is not None and expiration <= created:
            raise ValueError("Invalid expiration")

        revocation_fields = (
            self.revoked_at,
            self.revoked_by,
            self.revoke_reason,
        )

        present = tuple(
            value is not None
            for value in revocation_fields
        )

        if any(present) and not all(present):
            raise ValueError("Incomplete revocation metadata")

        revoked = None

        if all(present):
            revoked = normalize_utc(self.revoked_at)

            validate_identity(self.revoked_by)

            if self.revoke_reason != validate_reason(
                self.revoke_reason
            ):
                raise ValueError("Noncanonical revoke reason")

            if revoked < created:
                raise ValueError("Revocation before creation")

        object.__setattr__(self, "created_at", created)
        object.__setattr__(self, "expires_at", expiration)
        object.__setattr__(self, "revoked_at", revoked)

    @property
    def is_permanent(self):
        return self.expires_at is None


def create_permission_metadata(
    granted_by,
    *,
    reason,
    description="",
    expires_at=None,
    now=None,
):
    timestamp = normalize_utc(
        datetime.now(timezone.utc)
        if now is None else now
    )

    return PermissionMetadata(
        granted_by=validate_identity(granted_by),
        reason=validate_reason(reason),
        description=validate_description(description),
        created_at=timestamp,
        expires_at=expires_at,
    )


def permission_status(metadata, *, now):
    if type(metadata) is not PermissionMetadata:
        raise ValueError("Invalid permission metadata")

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


def permission_is_effective(metadata, *, now):
    # Invalid metadata must never grant access.
    try:
        return (
            permission_status(metadata, now=now)
            is PermissionStatus.ACTIVE
        )
    except (TypeError, ValueError, OverflowError):
        return False


def revoke_permission_metadata(
    metadata,
    revoked_by,
    *,
    reason,
    now=None,
):
    if type(metadata) is not PermissionMetadata:
        raise ValueError("Invalid permission metadata")

    if metadata.revoked_at is not None:
        raise ValueError("Permission already revoked")

    timestamp = normalize_utc(
        datetime.now(timezone.utc)
        if now is None else now
    )

    if timestamp < metadata.created_at:
        raise ValueError("Revocation before creation")

    return replace(
        metadata,
        revoked_at=timestamp,
        revoked_by=validate_identity(revoked_by),
        revoke_reason=validate_reason(reason),
    )
