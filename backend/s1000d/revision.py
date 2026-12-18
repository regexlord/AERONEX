from fastapi import HTTPException
from backend.permissions.roles import is_admin
from backend.permissions.access import resolve_actor_identity


from backend.s1000d.repository import (
    RepositoryError,
    get_revision_xml
)

from backend.s1000d.validation import (
    validate_language,
    validate_country
)

from backend.audit.logger import log_event
from backend.database.transactions import write_transaction
from backend.database.transactions import read_snapshot


class RevisionError(RepositoryError):
    pass


class RevisionPermissionError(RevisionError):
    pass


class RevisionStateError(RevisionError):
    pass


class ReleaseValidationError(RevisionError):
    pass


VALID_STATES = {
    "draft",
    "released",
    "obsolete"
}


def get_revision(connection, revision_id):

    row = connection.execute("""
        SELECT
            id,
            module_id,
            issue_number,
            in_work,
            language,
            country,
            title,
            checksum,
            status,
            created_at
        FROM s1000d_revisions
        WHERE id=?
    """, (revision_id,)).fetchone()

    if row is None:
        raise RevisionError("Revision not found")

    return dict(row)


def get_revision_history(
    connection,
    module_id,
    language=None,
    country=None
):

    sql = """
        SELECT
            id,
            module_id,
            issue_number,
            in_work,
            language,
            country,
            title,
            checksum,
            status,
            created_at
        FROM s1000d_revisions
        WHERE module_id=?
    """

    params = [module_id]

    if language is not None:
        sql += " AND language=?"
        params.append(validate_language(language))

    if country is not None:
        sql += " AND country=?"
        params.append(validate_country(country))

    sql += """
        ORDER BY
            language,
            country,
            issue_number DESC,
            in_work DESC
    """

    return [
        dict(row)
        for row in connection.execute(sql, params)
    ]


def get_current_revision(
    connection,
    module_id,
    language,
    country
):

    language = validate_language(language)
    country = validate_country(country)

    row = connection.execute("""
        SELECT
            id,
            module_id,
            issue_number,
            in_work,
            language,
            country,
            title,
            checksum,
            status,
            created_at
        FROM s1000d_revisions
        WHERE module_id=?
        AND language=?
        AND country=?
        AND status='released'
        ORDER BY issue_number DESC, in_work DESC
        LIMIT 1
    """, (
        module_id,
        language,
        country
    )).fetchone()

    return dict(row) if row else None



def require_admin(connection, actor):

    try:
        role = actor["role"]
    except (KeyError, IndexError, TypeError):
        raise RevisionPermissionError(
            "Administrator permission required"
        ) from None

    if not is_admin(role):
        raise RevisionPermissionError(
            "Administrator permission required"
        )

    try:
        user_id = resolve_actor_identity(
            connection, actor
        )
    except HTTPException as error:
        raise RevisionPermissionError(
            "Administrator permission required"
        ) from error

    row = connection.execute(
        "SELECT user_id, name, role FROM users "
        "WHERE user_id=? AND digest!='!disabled'",
        (user_id,)
    ).fetchone()

    if row is None or not is_admin(row["role"]):
        raise RevisionPermissionError(
            "Administrator permission required"
        )

    return dict(row)


def check_release_readiness(
    connection,
    revision_id
):

    with read_snapshot(connection):
        revision = get_revision(
            connection,
            revision_id
        )

        get_revision_xml(
            connection,
            revision_id
        )

        reasons = []

        if revision["status"] != "draft":
            reasons.append("Revision is not a draft")

        if revision["in_work"] != "00":
            reasons.append("In-work number must be 00")

        reasons.append(
            "Official XSD and BREX validation "
            "is not implemented"
        )

        return {
            "revision_id": revision_id,
            "ready": False,
            "reasons": reasons
        }


def change_revision_status(
    connection,
    revision_id,
    target_status,
    actor
):

    if connection.in_transaction:
        raise RevisionError(
            "Revision engine requires an idle connection"
        )


    with write_transaction(connection):

        actor = require_admin(connection, actor)

        if target_status not in VALID_STATES:
            raise RevisionStateError(
                "Invalid revision status"
            )

        revision = get_revision(
            connection,
            revision_id
        )

        current = revision["status"]

        if current == target_status:
            raise RevisionStateError(
                "Revision already has this status"
            )

        if current == "obsolete":
            raise RevisionStateError(
                "Obsolete revisions cannot be reactivated"
            )

        if target_status == "released":

            if current != "draft":
                raise RevisionStateError(
                    "Only draft revisions can be released"
                )

            readiness = check_release_readiness(
                connection,
                revision_id
            )

            raise ReleaseValidationError(
                "; ".join(readiness["reasons"])
            )

        if not (
            current == "released"
            and target_status == "obsolete"
        ):
            raise RevisionStateError(
                "Invalid revision state transition"
            )

        get_revision_xml(
            connection,
            revision_id
        )

        connection.execute("""
            UPDATE s1000d_revisions
            SET status=?
            WHERE id=?
        """, (
            target_status,
            revision_id
        ))

        log_event(
            connection,
            actor=actor,
            module="s1000d",
            action="REVISION_STATUS_CHANGED",
            target_type="revision",
            target_id=revision_id,
            old_value={"status": current},
            new_value={"status": target_status}
        )

        result = get_revision(
            connection,
            revision_id
        )


        return result

