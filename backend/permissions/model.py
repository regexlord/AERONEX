"""Permission Data Model V2.

Pure policy primitives. No database, HTTP or session operations.
Not connected to the production authorization path yet.
"""

from dataclasses import dataclass
from enum import Enum

PERMISSION_MODEL_VERSION = "2.0.0"


class PermissionScope(str, Enum):
    CATEGORY = "category"
    BRANCH = "branch"
    RECORD = "record"


class PermissionEffect(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class PermissionOrigin(str, Enum):
    INDIVIDUAL = "individual"
    DEPARTMENT = "department"


@dataclass(frozen=True, slots=True)
class PermissionRule:
    scope: PermissionScope
    target: str
    effect: PermissionEffect
    origin: PermissionOrigin

    def __post_init__(self):

        if type(self.scope) is not PermissionScope:
            raise ValueError("Invalid permission scope")

        if type(self.effect) is not PermissionEffect:
            raise ValueError("Invalid permission effect")

        if type(self.origin) is not PermissionOrigin:
            raise ValueError("Invalid permission origin")

        if (
            type(self.target) is not str
            or not self.target
            or self.target != self.target.strip()
        ):
            raise ValueError("Invalid permission target")


def resolve_matching_effects(effects):
    """Resolve already matched, active permission effects.

    Any DENY overrides all ALLOW effects.
    Missing or malformed effects fail closed.
    """

    allowed = False

    for effect in effects:

        if type(effect) is not PermissionEffect:
            return PermissionEffect.DENY

        if effect is PermissionEffect.DENY:
            return PermissionEffect.DENY

        if effect is PermissionEffect.ALLOW:
            allowed = True

    return (
        PermissionEffect.ALLOW
        if allowed
        else PermissionEffect.DENY
    )


def resolve_matching_rules(rules):
    """Resolve pre-matched rules regardless of their origin.

    Target matching, identity validation and expiration
    filtering must be performed by the caller.
    """

    effects = []

    for rule in rules:

        if type(rule) is not PermissionRule:
            return PermissionEffect.DENY

        effects.append(rule.effect)

    return resolve_matching_effects(effects)
