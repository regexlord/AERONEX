"""Department domain model.

Independent of database, HTTP and session state.
Persistence and authorization integration are separate.
"""

import unicodedata

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from uuid import UUID, uuid4

DEPARTMENT_MODEL_VERSION = "1.0.0"

MAX_NAME_LENGTH = 120
MAX_DESCRIPTION_LENGTH = 2000


def normalize_department_name(value):

    if type(value) is not str:
        raise ValueError("Invalid department name")

    if any(
        unicodedata.category(ch).startswith("C")
        for ch in value
    ):
        raise ValueError("Invalid department name characters")

    name = " ".join(
        unicodedata.normalize("NFKC", value).split()
    )

    if not name or len(name) > MAX_NAME_LENGTH:
        raise ValueError("Invalid department name length")

    return name


def department_name_key(value):

    return unicodedata.normalize(
        "NFKC",
        normalize_department_name(value).casefold(),
    )


def validate_description(value):

    if type(value) is not str:
        raise ValueError("Invalid description")

    if len(value) > MAX_DESCRIPTION_LENGTH:
        raise ValueError("Description too long")

    if any(
        unicodedata.category(ch).startswith("C")
        and ch not in ("\n", "\t")
        for ch in value
    ):
        raise ValueError("Invalid description characters")

    return value.strip()


def validate_identity(value):

    if type(value) is not str:
        raise ValueError("Invalid identity")

    try:
        parsed = UUID(value)
    except (ValueError, AttributeError):
        raise ValueError("Invalid identity") from None

    if str(parsed) != value or parsed.int == 0:
        raise ValueError("Noncanonical identity")

    return value


def normalize_utc(value):

    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class Department:

    department_id: str
    name: str
    description: str
    is_active: bool
    created_by: str
    created_at: datetime
    updated_at: datetime

    def __post_init__(self):

        validate_identity(self.department_id)
        validate_identity(self.created_by)

        if self.name != normalize_department_name(self.name):
            raise ValueError("Noncanonical department name")

        if self.description != validate_description(
            self.description
        ):
            raise ValueError("Noncanonical description")

        if type(self.is_active) is not bool:
            raise ValueError("Invalid department status")

        created = normalize_utc(self.created_at)
        updated = normalize_utc(self.updated_at)

        if updated < created:
            raise ValueError("Invalid timestamp order")

        object.__setattr__(self, "created_at", created)
        object.__setattr__(self, "updated_at", updated)

    @property
    def name_key(self):
        return department_name_key(self.name)


def create_department(
    name,
    created_by,
    *,
    description="",
    now=None,
):

    timestamp = normalize_utc(
        datetime.now(timezone.utc)
        if now is None
        else now
    )

    return Department(
        department_id=str(uuid4()),
        name=normalize_department_name(name),
        description=validate_description(description),
        is_active=True,
        created_by=validate_identity(created_by),
        created_at=timestamp,
        updated_at=timestamp,
    )


def _next_timestamp(department, now):

    timestamp = normalize_utc(
        datetime.now(timezone.utc)
        if now is None
        else now
    )

    if timestamp < department.updated_at:
        raise ValueError("Timestamp regression")

    return timestamp


def update_department(
    department,
    *,
    name=None,
    description=None,
    now=None,
):

    if type(department) is not Department:
        raise ValueError("Invalid department")

    return replace(
        department,
        name=(
            department.name
            if name is None
            else normalize_department_name(name)
        ),
        description=(
            department.description
            if description is None
            else validate_description(description)
        ),
        updated_at=_next_timestamp(department, now),
    )


def set_department_active(
    department,
    active,
    *,
    now=None,
):

    if type(department) is not Department:
        raise ValueError("Invalid department")

    if type(active) is not bool:
        raise ValueError("Invalid department status")

    timestamp = _next_timestamp(department, now)

    if department.is_active is active:
        return department

    return replace(
        department,
        is_active=active,
        updated_at=timestamp,
    )


def department_is_eligible(department):

    return (
        type(department) is Department
        and department.is_active is True
    )
