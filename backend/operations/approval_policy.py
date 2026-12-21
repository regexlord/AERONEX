
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID

VERSION = "1.0.0"

TERMINAL_STATES = frozenset({
    "APPROVED", "REJECTED", "CANCELLED"
})


def valid_identity(value):
    if type(value) is not str:
        return False
    try:
        return str(UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def valid_reason(value):
    return (
        type(value) is str
        and value == value.strip()
        and 1 <= len(value) <= 1000
        and all(
            ord(char) >= 32
            and not 127 <= ord(char) <= 159
            for char in value
        )
    )


@dataclass(frozen=True, slots=True)
class ApprovalContext:
    actor_id: str
    requester_id: str
    personnel_id: str
    subject_user_id: str | None
    department_id: str
    actor_department_id: str
    role: str
    state: str
    session_verified: bool
    actor_active: bool
    requester_active: bool
    subject_active: bool
    personnel_active: bool
    department_active: bool
    binding_current: bool


@dataclass(frozen=True, slots=True)
class ApprovalGrant:
    actor_id: str
    department_id: str
    action: str
    effect: str
    starts_at: datetime
    expires_at: datetime | None = None
    revoked_at: datetime | None = None


def canonical_time(value):
    return (
        type(value) is datetime
        and value.tzinfo is timezone.utc
    )


def grant_is_valid(grant):
    if type(grant) is not ApprovalGrant:
        return False

    if not (
        valid_identity(grant.actor_id)
        and valid_identity(grant.department_id)
        and grant.action in ("APPROVED", "REJECTED")
        and grant.effect in ("ALLOW", "DENY")
        and canonical_time(grant.starts_at)
    ):
        return False

    if grant.expires_at is not None:
        if not canonical_time(grant.expires_at):
            return False
        if grant.expires_at <= grant.starts_at:
            return False

    if grant.revoked_at is not None:
        if not canonical_time(grant.revoked_at):
            return False
        if grant.revoked_at < grant.starts_at:
            return False

    return True


def grant_is_active(grant, now):
    return (
        grant.starts_at <= now
        and (
            grant.expires_at is None
            or now < grant.expires_at
        )
        and (
            grant.revoked_at is None
            or now < grant.revoked_at
        )
    )


def evaluate_decision(
    context,
    action,
    reason,
    *,
    grants=(),
    now=None,
):
    if type(context) is not ApprovalContext:
        return False

    if type(action) is not str:
        return False

    if action not in TERMINAL_STATES:
        return False

    if not valid_reason(reason):
        return False

    if context.role != "01":
        return False

    if context.state != "PENDING":
        return False

    identities = (
        context.actor_id,
        context.requester_id,
        context.personnel_id,
        context.department_id,
        context.actor_department_id,
    )

    if not all(map(valid_identity, identities)):
        return False

    if context.subject_user_id is not None:
        if not valid_identity(context.subject_user_id):
            return False

    flags = (
        context.session_verified,
        context.actor_active,
        context.requester_active,
        context.subject_active,
        context.personnel_active,
        context.department_active,
        context.binding_current,
    )

    if not all(flag is True for flag in flags):
        return False

    if context.actor_department_id != context.department_id:
        return False

    current = (
        datetime.now(timezone.utc)
        if now is None else now
    )

    if not canonical_time(current):
        return False

    if action == "CANCELLED":
        return context.actor_id == context.requester_id

    if context.actor_id in (
        context.requester_id,
        context.subject_user_id,
    ):
        return False

    if type(grants) not in (tuple, list):
        return False

    allowed = False

    for grant in grants:
        if not grant_is_valid(grant):
            return False

        if grant.actor_id != context.actor_id:
            continue

        if grant.department_id != context.department_id:
            continue

        if grant.action != action:
            continue

        if not grant_is_active(grant, current):
            continue

        if grant.effect == "DENY":
            return False

        if grant.effect == "ALLOW":
            allowed = True

    return allowed
