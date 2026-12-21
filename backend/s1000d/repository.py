
import uuid
import hashlib
import hmac

from backend.s1000d.importer import import_data_module
from backend.database.transactions import write_transaction


class RepositoryError(ValueError):
    pass


class RevisionConflictError(RepositoryError):
    pass


def new_id():
    return str(uuid.uuid4())


def store_data_module(connection, data):

    metadata = import_data_module(data)

    if connection.in_transaction:
        raise RepositoryError(
            "Repository requires an idle connection"
        )


    with write_transaction(connection):

        module = connection.execute("""
            SELECT id
            FROM s1000d_modules
            WHERE dmc=?
        """, (metadata["dmc"],)).fetchone()

        if module is None:

            module_id = new_id()

            connection.execute("""
                INSERT INTO s1000d_modules (
                    id, dmc
                )
                VALUES (?,?)
            """, (
                module_id,
                metadata["dmc"]
            ))

        else:
            module_id = module[0]

        identity = (
            module_id,
            metadata["issue_number"],
            metadata["in_work"],
            metadata["language"],
            metadata["country"]
        )

        existing = connection.execute("""
            SELECT id, checksum, xml_content
            FROM s1000d_revisions
            WHERE module_id=?
            AND issue_number=?
            AND in_work=?
            AND language=?
            AND country=?
        """, identity).fetchone()

        if existing:

            if (
                existing[1] == metadata["sha256"]
                and existing[2] == data
            ):


                return {
                    "module_id": module_id,
                    "revision_id": existing[0],
                    "dmc": metadata["dmc"],
                    "result": "duplicate"
                }

            raise RevisionConflictError(
                "Same revision identity, different content"
            )

        revision_id = new_id()

        connection.execute("""
            INSERT INTO s1000d_revisions (
                id,
                module_id,
                issue_number,
                in_work,
                language,
                country,
                title,
                xml_content,
                checksum,
                status
            )
            VALUES (?,?,?,?,?,?,?,?,?,?)
        """, (
            revision_id,
            module_id,
            metadata["issue_number"],
            metadata["in_work"],
            metadata["language"],
            metadata["country"],
            metadata["title"],
            data,
            metadata["sha256"],
            "draft"
        ))

        connection.execute("""
            INSERT INTO s1000d_validation (
                id,
                revision_id,
                validation_type,
                result,
                message
            )
            VALUES (?,?,?,?,?)
        """, (
            new_id(),
            revision_id,
            "metadata",
            "passed",
            "Basic XML and DMC metadata checks passed"
        ))


        return {
            "module_id": module_id,
            "revision_id": revision_id,
            "dmc": metadata["dmc"],
            "result": "created",
            "status": "draft"
        }



def list_modules(connection):

    rows = connection.execute("""
        SELECT
            m.id,
            m.dmc,
            m.created_at,
            COUNT(r.id) AS revision_count
        FROM s1000d_modules m
        LEFT JOIN s1000d_revisions r
            ON r.module_id=m.id
        GROUP BY m.id, m.dmc, m.created_at
        ORDER BY m.dmc
    """).fetchall()

    return [dict(row) for row in rows]


def list_revisions(connection, module_id):

    rows = connection.execute("""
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
        ORDER BY
            language,
            country,
            issue_number DESC,
            in_work DESC
    """, (module_id,)).fetchall()

    return [dict(row) for row in rows]


def get_revision_xml(connection, revision_id):

    row = connection.execute("""
        SELECT xml_content, checksum
        FROM s1000d_revisions
        WHERE id=?
    """, (revision_id,)).fetchone()

    if row is None:
        raise RepositoryError("Revision not found")

    data = row[0]

    actual = hashlib.sha256(data).hexdigest()

    if not hmac.compare_digest(actual, row[1]):
        raise RepositoryError(
            "XML checksum mismatch"
        )

    return data
