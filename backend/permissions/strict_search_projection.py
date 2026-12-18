
"""Strict request-local search authorization projection."""

from . import batch_authorization_v9 as engine

from .model import PermissionScope

from .batch_projection_branches import (
    load_projection_branches,
)

from .batch_record_identity_v2 import (
    load_record_identity_states,
)

from .strict_search_authorization import (
    StrictAuthorizationError,
)

STRICT_PROJECTION_VERSION = "1.0.0"

# Immutable enum members. No permission decision is cached.
_RECORD_SCOPE = PermissionScope.RECORD
_CATEGORY_SCOPE = PermissionScope.CATEGORY
_BRANCH_SCOPE = PermissionScope.BRANCH


def prepare_strict_projection(connection, rows, *, _compact=False):

    engine.require_context(connection)

    projections = {}
    compact_flat = _compact

    for row in rows:

        record_id, kind, code = row

        if (
            not engine.valid_record_id(record_id)
            or record_id in projections
            or type(kind) is not str
            or kind not in engine.VALID_KINDS
            or type(code) is not str
            or len(code) > 512
            or engine.CODE_PATTERN.fullmatch(code) is None
        ):

            raise StrictAuthorizationError(
                "Invalid record projection"
            )

        projections[record_id] = (
            record_id, kind, code
        )

        if compact_flat and (kind != "topic" or "-" in code):
            compact_flat = False

    identities = tuple(projections)

    states = load_record_identity_states(
        connection, identities
    )

    if (
        states.keys() != projections.keys()
        if type(states) is dict
        else set(states) != set(identities)
    ):

        raise StrictAuthorizationError(
            "Incomplete identity states"
        )

    if any(
        state != "ACTIVE"
        for state in states.values()
    ):

        raise StrictAuthorizationError(
            "Inactive record identity"
        )

    if _compact:

        branches, invalid = load_projection_branches(
            connection,
            projections,
            _verified_states=states,
            _compact_flat=True,
        )

    else:

        branches, invalid = load_projection_branches(
            connection,
            projections,
            _verified_states=states,
        )

    if invalid:

        raise StrictAuthorizationError(
            "Invalid hierarchy"
        )

    ancestors_by_code = {}

    if compact_flat:

        for record_id, kind, code in projections.values():

            branch_id = branches.get(code)

            if (
                not engine.valid_record_id(branch_id)
                or branch_id != record_id
            ):
                raise StrictAuthorizationError("Invalid branch identity")

            ancestors_by_code[code] = (code,)

        return projections, branches, ancestors_by_code

    for record_id, kind, code in projections.values():

        # A single-level branch needs no ancestor walk. Keep all
        # branch identity and topic-ID checks on this direct path.
        if "-" not in code:
            if code not in ancestors_by_code:
                ancestors_by_code[code] = (code,)
            branch = branches.get(code)

            if _compact:
                branch_id = branch
            else:
                if branch is None or branch.code != code:
                    raise StrictAuthorizationError("Invalid branch identity")
                branch_id = branch.record_id

            if not engine.valid_record_id(branch_id):
                raise StrictAuthorizationError("Invalid branch identity")

            if kind == "topic" and branch_id != record_id:
                raise StrictAuthorizationError("Topic identity mismatch")
            continue

        if code not in ancestors_by_code:

            if "-" not in code:

                ancestors_by_code[code] = (code,)

            else:

                parts = code.split("-")

                ancestors_by_code[code] = tuple(
                    "-".join(parts[:depth])
                    for depth in range(
                        1, len(parts) + 1
                    )
                )

        for ancestor in ancestors_by_code[code]:

            branch = branches.get(ancestor)

            if _compact:

                branch_id = branch

            else:

                if branch is None or branch.code != ancestor:
                    raise StrictAuthorizationError("Invalid branch identity")

                branch_id = branch.record_id

            if not engine.valid_record_id(branch_id):
                raise StrictAuthorizationError("Invalid branch identity")

            if (
                kind == "topic"
                and ancestor == code
                and branch_id != record_id
            ):

                raise StrictAuthorizationError(
                    "Topic identity mismatch"
                )

    return projections, branches, ancestors_by_code


class _PreparedScopeIndex:

    __slots__ = (
        "records",
        "categories",
        "branches",
    )

    def __init__(
        self,
        records,
        categories,
        branches,
    ):

        self.records = frozenset(records)
        self.categories = frozenset(categories)
        self.branches = frozenset(branches)


def prepare_strict_permission_indexes(allow, deny):

    # Only exact canonical permission indexes can enter
    # the compact request-local representation.
    # Unexpected index structures retain original behavior.

    prepared = []

    for index in (allow, deny):

        if type(index) not in (set, frozenset):
            return allow, deny

        buckets = {
            _RECORD_SCOPE: set(),
            _CATEGORY_SCOPE: set(),
            _BRANCH_SCOPE: set(),
        }

        for key in index:

            if (
                type(key) is not tuple
                or len(key) != 2
                or type(key[0]) is not PermissionScope
                or type(key[1]) is not str
                or key[0] not in buckets
            ):
                return allow, deny

            buckets[key[0]].add(key[1])

        prepared.append(
            _PreparedScopeIndex(
                buckets[_RECORD_SCOPE],
                buckets[_CATEGORY_SCOPE],
                buckets[_BRANCH_SCOPE],
            )
        )

    return tuple(prepared)


def authorize_strict_projection(
    role,
    projection,
    ancestors,
    allow,
    deny,
):

    if type(role) is not str or role not in (
        "01", "02", "03"
    ):

        raise StrictAuthorizationError(
            "Invalid role"
        )

    record_id, kind, code = projection

    if role in ("01", "02"):
        return True

    if (
        type(allow) is _PreparedScopeIndex
        and type(deny) is _PreparedScopeIndex
    ):

        if type(ancestors) is not tuple:
            raise StrictAuthorizationError(
                "Invalid ancestors for prepared permission index"
            )

        record_key = str(record_id)

        if (
            record_key in deny.records
            or kind in deny.categories
        ):
            return False

        allowed = (
            record_key in allow.records
            or kind in allow.categories
        )

        for ancestor in ancestors:

            if ancestor in deny.branches:
                return False

            if (
                not allowed
                and ancestor in allow.branches
            ):
                allowed = True

        return allowed

    if (
        type(allow) in (set, frozenset)
        and type(deny) in (set, frozenset)
        and type(ancestors) is tuple
    ):
        record_key = (_RECORD_SCOPE, str(record_id))
        category_key = (_CATEGORY_SCOPE, kind)
        if record_key in deny or category_key in deny:
            return False
        allowed = record_key in allow or category_key in allow
        for ancestor in ancestors:
            branch_key = (_BRANCH_SCOPE, ancestor)
            if branch_key in deny:
                return False
            if not allowed and branch_key in allow:
                allowed = True
        return allowed

    keys = {
        (_RECORD_SCOPE, str(record_id)),
        (_CATEGORY_SCOPE, kind),
    }

    keys.update(
        (_BRANCH_SCOPE, ancestor)
        for ancestor in ancestors
    )

    return not bool(keys & deny) and bool(keys & allow)
