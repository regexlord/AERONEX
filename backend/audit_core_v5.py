from __future__ import annotations

import json
import re

from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from uuid import uuid4


class AuditContractError(ValueError):
    pass


EVENT_REGISTRY = MappingProxyType({
    "LOGIN_SUCCESS": "authentication",
    "LOGIN_FAILED": "authentication",
    "LOGOUT": "authentication",
    "SESSION_REVOKED": "authentication",
    "PASSWORD_RESET": "authentication",

    "USER_CREATED": "users",
    "USER_UPDATED": "users",
    "USER_ACTIVATED": "users",
    "USER_DISABLED": "users",

    "PERMISSION_GRANTED": "permissions",
    "PERMISSION_REVOKED": "permissions",
    "PERMISSION_DENIED": "permissions",

    "DOCUMENT_CREATED": "documents",
    "DOCUMENT_UPDATED": "documents",
    "DOCUMENT_UPLOADED": "documents",
    "DOCUMENT_DELETED": "documents",

    "FILE_VIEWED": "files",
    "FILE_DOWNLOADED": "files",
    "FILE_ACCESS_DENIED": "files",

    "XML_VALIDATED": "s1000d",
    "REVISION_CREATED": "s1000d",
    "REVISION_VIEWED": "s1000d",

    "ACCESS_DENIED": "security",
    "INTEGRITY_FAILURE": "security",

    "DATABASE_MIGRATION": "system",
    "BACKUP_CREATED": "system",
    "AUDIT_EXPORTED": "system",

    "AIRCRAFT_CREATED": "aircraft",
    "CONFIGURATION_UPDATED": "aircraft",

    "MAINTENANCE_PLANNED": "maintenance",
    "WORK_ORDER_CREATED": "maintenance",
    "WORK_ORDER_MATCHED": "maintenance",
    "WORK_ORDER_COMPLETED": "maintenance",

    "NETWORK_SCAN_COMPLETED": "documents",
    "DOCUMENT_MATCHED": "documents",

    "STOCK_UPDATED": "materials",
    "COMPONENT_CREATED": "materials",

    "PERSONNEL_UPDATED": "personnel",
    "LEAVE_REQUESTED": "personnel",

    "REQUEST_APPROVED": "approvals",
    "REQUEST_REJECTED": "approvals",
})


VALID_RESULTS = frozenset({
    "success",
    "denied",
    "failure",
})


VALID_REASONS = frozenset({
    "completed",
    "invalid_credentials",
    "invalid_session",
    "account_disabled",
    "insufficient_permission",
    "invalid_input",
    "resource_unavailable",
    "integrity_mismatch",
    "operation_failed",
    "system_operation",
})


STATE_FIELDS = frozenset({
    "role",
    "active",
    "status",
    "scope",
    "effect",
    "revision",
})


IDENTIFIER = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}\Z"
)


def identifier(value, field, optional=False):

    if optional and value is None:
        return None

    if type(value) is int:
        if value <= 0:
            raise AuditContractError(
                "Invalid " + field
            )
        value = str(value)

    if (
        type(value) is not str
        or IDENTIFIER.fullmatch(value) is None
    ):
        raise AuditContractError(
            "Invalid " + field
        )

    return value


def safe_state(value):

    if value is None:
        return "{}"

    if type(value) is not dict:
        raise AuditContractError(
            "State must be a dictionary"
        )

    result = {}

    for key, item in value.items():

        if type(key) is not str or key not in STATE_FIELDS:
            raise AuditContractError(
                "Unapproved state field"
            )

        if key == "active":

            if type(item) is not bool:
                raise AuditContractError(
                    "Invalid active state"
                )

        elif key == "role":

            if type(item) is not str or item not in {
                "01", "02", "03"
            }:
                raise AuditContractError(
                    "Invalid role state"
                )

        elif key == "effect":

            if type(item) is not str or item not in {
                "ALLOW", "DENY"
            }:
                raise AuditContractError(
                    "Invalid effect state"
                )

        elif key == "scope":

            if type(item) is not str or item not in {
                "category", "branch", "record"
            }:
                raise AuditContractError(
                    "Invalid scope state"
                )

        elif key == "status":

            if type(item) is not str or item not in {
                "active", "inactive", "pending",
                "approved", "rejected", "completed",
                "cancelled", "draft", "released",
                "superseded"
            }:
                raise AuditContractError(
                    "Invalid status state"
                )

        elif key == "revision":

            if (
                type(item) is not int
                or item < 0
                or item > 2147483647
            ):
                raise AuditContractError(
                    "Invalid revision state"
                )

        result[key] = item

    return json.dumps(
        result,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )


@dataclass(frozen=True, slots=True)
class AuditActor:

    actor_id: str | None
    username: str | None
    role: str | None

    def __post_init__(self):

        if (
            self.actor_id is None
            and self.username is None
            and self.role is None
        ):
            return

        object.__setattr__(
            self,
            "actor_id",
            identifier(self.actor_id, "actor_id")
        )

        if (
            type(self.username) is not str
            or not self.username.strip()
            or len(self.username) > 128
            or any(
                ord(char) < 32 or ord(char) == 127
                for char in self.username
            )
        ):
            raise AuditContractError(
                "Invalid actor username"
            )

        if (
            type(self.role) is not str
            or self.role not in {"01", "02", "03"}
        ):
            raise AuditContractError(
                "Invalid actor role"
            )

    @classmethod
    def anonymous(cls):
        return cls(None, None, None)


@dataclass(frozen=True, slots=True)
class AuditEvent:

    event_id: str
    timestamp: str
    actor: AuditActor
    module: str
    action: str
    resource_type: str | None
    resource_id: str | None
    result: str
    reason: str
    request_id: str
    previous_state: str
    new_state: str

    def as_record(self):

        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "actor_id": self.actor.actor_id,
            "username": self.actor.username,
            "role": self.actor.role,
            "module": self.module,
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "result": self.result,
            "reason": self.reason,
            "request_id": self.request_id,
            "previous_state": json.loads(
                self.previous_state
            ),
            "new_state": json.loads(
                self.new_state
            ),
        }


def build_event(
    action,
    actor,
    *,
    result="success",
    reason="completed",
    resource_type=None,
    resource_id=None,
    request_id=None,
    previous_state=None,
    new_state=None,
):

    if type(action) is not str or action not in EVENT_REGISTRY:
        raise AuditContractError(
            "Unregistered audit action"
        )

    if type(actor) is not AuditActor:
        raise AuditContractError(
            "Invalid audit actor"
        )

    if type(result) is not str or result not in VALID_RESULTS:
        raise AuditContractError(
            "Invalid audit result"
        )

    if type(reason) is not str or reason not in VALID_REASONS:
        raise AuditContractError(
            "Invalid audit reason"
        )

    if result == "success" and reason not in {
        "completed", "system_operation"
    }:
        raise AuditContractError(
            "Inconsistent success reason"
        )

    if result != "success" and reason in {
        "completed", "system_operation"
    }:
        raise AuditContractError(
            "Inconsistent failure reason"
        )

    if action == "LOGIN_FAILED" and result == "success":
        raise AuditContractError(
            "Inconsistent login result"
        )

    if action == "LOGIN_SUCCESS" and result != "success":
        raise AuditContractError(
            "Inconsistent login result"
        )

    if action.endswith("_DENIED") and result != "denied":
        raise AuditContractError(
            "Inconsistent denial result"
        )

    if actor.actor_id is None:

        anonymous_actions = {
            "LOGIN_FAILED",
            "ACCESS_DENIED",
            "FILE_ACCESS_DENIED",
            "DATABASE_MIGRATION",
            "BACKUP_CREATED",
            "INTEGRITY_FAILURE",
        }

        if action not in anonymous_actions:
            raise AuditContractError(
                "Authenticated actor required"
            )

    if resource_id is not None and resource_type is None:
        raise AuditContractError(
            "Resource type required"
        )

    return AuditEvent(
        event_id=uuid4().hex,
        timestamp=datetime.now(
            timezone.utc
        ).isoformat(timespec="microseconds"),
        actor=actor,
        module=EVENT_REGISTRY[action],
        action=action,
        resource_type=identifier(
            resource_type,
            "resource_type",
            optional=True
        ),
        resource_id=identifier(
            resource_id,
            "resource_id",
            optional=True
        ),
        result=result,
        reason=reason,
        request_id=identifier(
            uuid4().hex if request_id is None else request_id,
            "request_id"
        ),
        previous_state=safe_state(previous_state),
        new_state=safe_state(new_state),
    )


class AuditService:
    # The caller supplies a trusted actor and a transactional writer.
    # This service does not authenticate, authorize or commit.

    def __init__(self, writer):

        if not callable(writer):
            raise AuditContractError(
                "Audit writer must be callable"
            )

        self._writer = writer

    def record(self, action, actor, **fields):

        event = build_event(
            action,
            actor,
            **fields
        )

        self._writer(event.as_record())

        return event
