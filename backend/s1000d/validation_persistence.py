
import json
import uuid
import re

from datetime import datetime, timezone

from backend.s1000d.repository import get_revision_xml
from backend.s1000d.revision import require_admin
from backend.s1000d.importer import import_data_module
from backend.s1000d.secure_xml import parse_secure_xml
from backend.s1000d.xsd_validator import validate_xsd
from backend.audit.logger import log_event
from backend.database.transactions import write_transaction


SUPPORTED_ISSUE = "5.0"

XSI = "http://www.w3.org/2001/XMLSchema-instance"


class ValidationPersistenceError(ValueError):
    pass


def utc_timestamp():

    return datetime.now(timezone.utc).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def resolve_document_schema(data):

    root, metadata = parse_secure_xml(data)

    if root.tag != "dmodule":
        raise ValidationPersistenceError(
            "Only Data Modules are supported"
        )

    location = root.get(
        "{" + XSI + "}noNamespaceSchemaLocation"
    )

    if not location:
        raise ValidationPersistenceError(
            "Missing schema declaration"
        )

    pattern = (
        r"https?://www[.]s1000d[.]org/"
        r"S1000D_5-0/xml_schema_flat/"
        r"([A-Za-z0-9_-]+[.]xsd)"
    )

    match = re.fullmatch(pattern, location)

    if not match:
        raise ValidationPersistenceError(
            "Unsupported schema declaration: "
            + location
        )

    return SUPPORTED_ISSUE, match.group(1)


def validate_revision(connection, revision_id, actor):

    if connection.in_transaction:
        raise ValidationPersistenceError(
            "Idle connection required"
        )

    if not connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0]:

        raise ValidationPersistenceError(
            "Foreign keys must be enabled"
        )


    with write_transaction(connection):

        actor = require_admin(connection, actor)
        validator_id = actor["user_id"]

        revision = connection.execute("""
            SELECT
                r.status,
                r.checksum,
                r.standard_issue,
                r.schema_name,
                m.dmc,
                r.issue_number,
                r.in_work,
                r.language,
                r.country
            FROM s1000d_revisions r
            JOIN s1000d_modules m
                ON m.id=r.module_id
            WHERE r.id=?
        """, (revision_id,)).fetchone()

        if revision is None:
            raise ValidationPersistenceError(
                "Revision not found"
            )

        if revision[0] != "draft":
            raise ValidationPersistenceError(
                "Only draft revisions can be validated"
            )

        data = get_revision_xml(
            connection,
            revision_id
        )

        metadata = import_data_module(data)

        identity = (
            metadata["dmc"],
            metadata["issue_number"],
            metadata["in_work"],
            metadata["language"],
            metadata["country"]
        )

        if identity != tuple(revision[4:9]):
            raise ValidationPersistenceError(
                "Stored revision identity mismatch"
            )

        issue, schema_name = resolve_document_schema(data)

        if revision[2] and revision[2] != issue:
            raise ValidationPersistenceError(
                "Standard issue mismatch"
            )

        if revision[3] and revision[3] != schema_name:
            raise ValidationPersistenceError(
                "Schema name mismatch"
            )

        result = validate_xsd(
            data,
            issue,
            schema_name
        )

        provenance = result["provenance"]

        if provenance["document_checksum"] != revision[1]:
            raise ValidationPersistenceError(
                "Document checksum mismatch"
            )

        validation_id = str(uuid.uuid4())

        timestamp = utc_timestamp()

        message = (
            "XSD validation passed"
            if result["valid"]
            else "XSD validation failed"
        )

        details = json.dumps(
            {
                "format_version": 1,
                "errors": result["errors"],
                "provenance": provenance
            },
            ensure_ascii=False,
            sort_keys=True
        )

        connection.execute("""
            INSERT INTO s1000d_validation (
                id,
                revision_id,
                validation_type,
                result,
                message,
                validated_at,
                standard_issue,
                schema_name,
                schema_checksum,
                schema_bundle_checksum,
                document_checksum,
                engine_version,
                error_details,
                validated_by
            )
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            validation_id,
            revision_id,
            "xsd",
            result["result"],
            message,
            timestamp,
            issue,
            schema_name,
            provenance["schema_checksum"],
            provenance["schema_bundle_checksum"],
            provenance["document_checksum"],
            provenance["engine_version"],
            details,
            validator_id
        ))

        connection.execute("""
            UPDATE s1000d_revisions
            SET standard_issue=?, schema_name=?
            WHERE id=?
        """, (
            issue,
            schema_name,
            revision_id
        ))

        log_event(
            connection,
            actor=actor,
            module="s1000d",
            action="XSD_VALIDATION_COMPLETED",
            target_type="revision",
            target_id=revision_id,
            result=(
                "success"
                if result["valid"]
                else "failed"
            ),
            details=json.dumps({
                "validation_id": validation_id,
                "schema_name": schema_name,
                "result": result["result"]
            })
        )


        return {
            "validation_id": validation_id,
            "revision_id": revision_id,
            "validated_at": timestamp,
            **result
        }

