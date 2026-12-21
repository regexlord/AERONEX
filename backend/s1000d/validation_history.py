
import json

from backend.s1000d.revision import require_admin
from backend.database.transactions import read_snapshot


class ValidationHistoryError(ValueError):
    pass


def require_revision(connection, revision_id):

    row = connection.execute("""
        SELECT id
        FROM s1000d_revisions
        WHERE id=?
    """, (revision_id,)).fetchone()

    if row is None:
        raise ValidationHistoryError(
            "Revision not found"
        )


def serialize_record(cursor, row):

    record = dict(zip(
        [column[0] for column in cursor.description],
        row
    ))

    try:
        record["error_details"] = json.loads(
            record["error_details"]
        )
    except (ValueError, TypeError) as exc:
        raise ValidationHistoryError(
            "Invalid validation record"
        ) from exc

    return record


def get_validation_history(
    connection,
    revision_id,
    actor,
    validation_type=None,
    limit=100,
    offset=0
):

    with read_snapshot(connection):
        require_admin(connection, actor)
        require_revision(connection, revision_id)

        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValidationHistoryError("Invalid limit")

        if type(offset) is not int or offset < 0:
            raise ValidationHistoryError("Invalid offset")

        query = """
        SELECT
            v.*,
            u.name AS validator_username,
            u.full_name AS validator_full_name
        FROM s1000d_validation v
        LEFT JOIN users u
            ON u.user_id=v.validated_by
        WHERE v.revision_id=?
    """

        parameters = [revision_id]

        if validation_type is not None:

            if not isinstance(validation_type, str):
                raise ValidationHistoryError(
                    "Invalid validation type"
                )

            query += " AND v.validation_type=?"
            parameters.append(validation_type)

        query += """
        ORDER BY
            julianday(v.validated_at) DESC,
            v.rowid DESC
        LIMIT ? OFFSET ?
    """

        parameters.extend([limit, offset])

        cursor = connection.execute(
            query,
            parameters
        )

        return [
            serialize_record(cursor, row)
            for row in cursor.fetchall()
        ]


def get_latest_validation(
    connection,
    revision_id,
    actor,
    validation_type="xsd"
):

    history = get_validation_history(
        connection,
        revision_id,
        actor,
        validation_type=validation_type,
        limit=1
    )

    return history[0] if history else None


def get_validation_summary(
    connection,
    revision_id,
    actor
):

    with read_snapshot(connection):
        require_admin(connection, actor)
        require_revision(connection, revision_id)

        rows = connection.execute("""
        SELECT
            validation_type,
            result,
            COUNT(*)
        FROM s1000d_validation
        WHERE revision_id=?
        GROUP BY validation_type, result
    """, (revision_id,)).fetchall()

        summary = {
            "revision_id": revision_id,
            "total": 0,
            "passed": 0,
            "failed": 0,
            "warning": 0,
            "by_type": {}
        }

        for validation_type, result, count in rows:

            summary["total"] += count
            summary[result] += count

            entry = summary["by_type"].setdefault(
                validation_type,
                {
                    "total": 0,
                    "passed": 0,
                    "failed": 0,
                    "warning": 0
                }
            )

            entry["total"] += count
            entry[result] += count

        latest = get_latest_validation(
            connection,
            revision_id,
            actor
        )

        summary["latest_xsd"] = latest

        return summary
