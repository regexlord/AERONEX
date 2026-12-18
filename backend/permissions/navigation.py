"""Candidate navigation visibility engine.

Navigation visibility never grants record read access.
Caller owns authentication and transaction boundaries.
No production integration or persistent cache.
"""

from dataclasses import dataclass
from enum import Enum

from .batch_authorization_v9 import (
    require_context,
    build_permission_index,
    authorize_loaded_record,
    valid_record_id,
    CODE_PATTERN,
    VALID_KINDS,
)

from .identity_rule_loader_v9 import (
    load_effective_permission_rules_v9,
)

from .branch_identity import resolve_branch_identity

NAVIGATION_ENGINE_VERSION = "1.0.0"


class NavigationVisibility(str, Enum):
    FULL_ACCESS = "FULL_ACCESS"
    NAVIGATION_ONLY = "NAVIGATION_ONLY"
    HIDDEN = "HIDDEN"


@dataclass(frozen=True, slots=True)
class NavigationEntry:
    record_id: int
    code: str
    visibility: NavigationVisibility

    def __post_init__(self):
        if not valid_record_id(self.record_id):
            raise ValueError("Invalid navigation identity")

        if (
            type(self.code) is not str
            or CODE_PATTERN.fullmatch(self.code) is None
        ):
            raise ValueError("Invalid navigation code")

        if type(self.visibility) is not NavigationVisibility:
            raise ValueError("Invalid visibility")

        if self.visibility is NavigationVisibility.HIDDEN:
            raise ValueError("Hidden entries cannot be returned")


def build_navigation(connection, user_id, *, now=None):
    """Return visible topic entries only.

    Authorized records contribute their ancestor paths.
    Unauthorized topics on those paths are navigation-only.

    No title, filename, storage path, platform, part,
    restricted flag or permission metadata is returned.

    This operation must not be used as a read-access check.
    """

    try:
        require_context(connection)

        loaded = load_effective_permission_rules_v9(
            connection,
            user_id,
            now=now,
        )

        if loaded.role not in ("01", "02", "03"):
            return ()

        allow, deny = build_permission_index(loaded)

        if loaded.role == "03" and not allow:
            return ()

        rows = connection.execute(
            """
            SELECT id,code,kind
            FROM main.records
            ORDER BY code,id
            """
        ).fetchall()

        branch_cache = {}
        full_topics = set()
        required_topics = {}
        seen = set()

        for row in rows:
            record_id, code, kind = row

            if (
                not valid_record_id(record_id)
                or record_id in seen
                or type(code) is not str
                or CODE_PATTERN.fullmatch(code) is None
                or type(kind) is not str
                or kind not in VALID_KINDS
            ):
                return ()

            seen.add(record_id)

            authorized = authorize_loaded_record(
                connection,
                loaded.role,
                record_id,
                allow,
                deny,
                branch_cache,
            )

            if authorized is not True:
                continue

            if kind == "topic":
                full_topics.add(record_id)

            parts = code.split("-")

            for depth in range(1, len(parts) + 1):
                prefix = "-".join(parts[:depth])

                branch = branch_cache.get(prefix)

                if branch is None:
                    branch = resolve_branch_identity(
                        connection,
                        prefix,
                    )
                    branch_cache[prefix] = branch

                previous = required_topics.get(prefix)

                if (
                    previous is not None
                    and previous != branch.record_id
                ):
                    return ()

                required_topics[prefix] = branch.record_id

        entries = []

        for code, record_id in sorted(
            required_topics.items()
        ):
            visibility = (
                NavigationVisibility.FULL_ACCESS
                if record_id in full_topics
                else NavigationVisibility.NAVIGATION_ONLY
            )

            entries.append(
                NavigationEntry(
                    record_id,
                    code,
                    visibility,
                )
            )

        return tuple(entries)

    except Exception:
        return ()


def navigation_visibility(
    connection,
    user_id,
    record_id,
    *,
    now=None,
):
    """Classify a topic without exposing hidden metadata."""

    if not valid_record_id(record_id):
        return NavigationVisibility.HIDDEN

    for entry in build_navigation(
        connection,
        user_id,
        now=now,
    ):
        if entry.record_id == record_id:
            return entry.visibility

    return NavigationVisibility.HIDDEN
