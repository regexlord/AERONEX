"""Strict authorization for enumerated search records."""

from backend.permissions import batch_authorization_v9 as engine

from backend.permissions.model import PermissionScope

STRICT_SEARCH_AUTHORIZATION_VERSION = "1.0.0"


class StrictAuthorizationError(RuntimeError):
    """An authorization integrity check failed."""


def authorize_strict_search_record(
    connection,
    role,
    record_id,
    allow,
    deny,
    branch_cache,
):
    if not engine.valid_record_id(record_id):
        raise StrictAuthorizationError("Invalid record identity")

    if type(role) is not str or role not in ("01", "02", "03"):
        raise StrictAuthorizationError("Invalid role")

    if engine.record_identity_state(
        connection, record_id
    ) != "ACTIVE":
        raise StrictAuthorizationError("Inactive record identity")

    record = connection.execute(
        "SELECT id,kind,code FROM main.records WHERE id=?",
        (record_id,),
    ).fetchone()

    if record is None or len(record) != 3:
        raise StrictAuthorizationError("Missing record")

    identity, kind, code = record

    if (
        type(identity) is not int
        or identity != record_id
        or type(kind) is not str
        or kind not in engine.VALID_KINDS
        or type(code) is not str
        or len(code) > 512
        or engine.CODE_PATTERN.fullmatch(code) is None
    ):
        raise StrictAuthorizationError("Invalid record attributes")

    parts = code.split("-")

    ancestors = tuple(
        "-".join(parts[:depth])
        for depth in range(1, len(parts) + 1)
    )

    for ancestor in ancestors:
        branch = branch_cache.get(ancestor)

        if branch is None:
            branch = engine.resolve_branch_identity(
                connection, ancestor
            )

        if (
            branch.code != ancestor
            or not engine.valid_record_id(branch.record_id)
        ):
            raise StrictAuthorizationError("Invalid branch identity")

        if (
            kind == "topic"
            and ancestor == code
            and branch.record_id != record_id
        ):
            raise StrictAuthorizationError("Topic identity mismatch")

        branch_cache[ancestor] = branch

    if role in ("01", "02"):
        return True

    keys = {
        (PermissionScope.RECORD, str(record_id)),
        (PermissionScope.CATEGORY, kind),
    }

    keys.update(
        (PermissionScope.BRANCH, ancestor)
        for ancestor in ancestors
    )

    return not bool(keys & deny) and bool(keys & allow)
