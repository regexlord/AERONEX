
from lxml import etree

from backend.s1000d.revision import require_admin
from backend.database.transactions import read_snapshot

from backend.s1000d.repository import (
    get_revision_xml
)

from backend.s1000d.validation_history import (
    get_latest_validation
)

from backend.s1000d.validation_persistence import (
    resolve_document_schema
)

from backend.s1000d.fingerprinting import (
    fingerprint_schema,
    sha256_bytes,
    canonical_checksum,
    schema_bundle_manifest
)

from backend.s1000d.xsd_validator import (
    VALIDATION_ENGINE_VERSION
)


FRESHNESS_ENGINE_VERSION = "1.0.0"


def check_validation_freshness(
    connection,
    revision_id,
    actor
):

    with read_snapshot(connection):
        require_admin(connection, actor)

        latest = get_latest_validation(
            connection,
            revision_id,
            actor,
            validation_type="xsd"
        )

        response = {
            "revision_id": revision_id,
            "validation_id": None,
            "status": "NOT_VALIDATED",
            "current": False,
            "revalidation_required": True,
            "freshness_engine_version":
                FRESHNESS_ENGINE_VERSION,
            "reasons": []
        }

        if latest is None:

            response["reasons"].append(
                "No XSD validation found"
            )

            return response

        response["validation_id"] = latest["id"]

        if latest["result"] != "passed":

            response["status"] = "FAILED"

            response["reasons"].append(
                "Latest XSD validation did not pass"
            )

            return response

        reasons = response["reasons"]

        try:

            data = get_revision_xml(
                connection,
                revision_id
            )

            revision = connection.execute("""
            SELECT standard_issue, schema_name
            FROM s1000d_revisions
            WHERE id=?
        """, (revision_id,)).fetchone()

        except Exception as exc:

            response["status"] = "ERROR"

            reasons.append(
                "Integrity verification failed: "
                + type(exc).__name__
            )

            return response

    try:

        issue, schema_name = resolve_document_schema(
            data
        )

        document_checksum = sha256_bytes(data)

        fingerprint = fingerprint_schema(
            issue,
            schema_name
        )

        expected = {
            "document_checksum": document_checksum,
            "standard_issue": issue,
            "schema_name": schema_name,
            "schema_checksum":
                fingerprint["schema_checksum"],
            "schema_bundle_checksum":
                fingerprint["schema_bundle_checksum"],
            "engine_version":
                VALIDATION_ENGINE_VERSION
        }

        for field, value in expected.items():

            if latest.get(field) != value:

                reasons.append(
                    field + " changed or missing"
                )

        if tuple(revision) != (issue, schema_name):

            reasons.append(
                "Revision schema binding mismatch"
            )

        details = latest["error_details"]

        if not isinstance(details, dict):

            reasons.append(
                "Missing validation provenance"
            )

            provenance = {}

        else:

            if details.get("format_version") != 1:

                reasons.append(
                    "Unsupported provenance format"
                )

            provenance = details.get("provenance", {})

        if not isinstance(provenance, dict):

            raise ValueError(
                "Invalid provenance structure"
            )

        runtime = {
            "lxml_version": ".".join(
                map(str, etree.LXML_VERSION)
            ),
            "libxml_version": ".".join(
                map(str, etree.LIBXML_VERSION)
            ),
            "fingerprint_version":
                fingerprint["fingerprint_version"]
        }

        for field, value in runtime.items():

            if provenance.get(field) != value:

                reasons.append(
                    field + " changed or missing"
                )

        for field in (
            "document_checksum",
            "schema_checksum",
            "schema_bundle_checksum",
            "engine_version"
        ):

            if provenance.get(field) != latest.get(field):

                reasons.append(
                    field + " provenance mismatch"
                )

        dependencies = provenance.get(
            "schema_dependencies"
        )

        if not isinstance(dependencies, list):

            reasons.append(
                "Missing dependency manifest"
            )

        else:

            if len(dependencies) != provenance.get(
                "dependency_count"
            ):

                reasons.append(
                    "Dependency count mismatch"
                )

            if canonical_checksum(dependencies) != (
                provenance.get("dependency_checksum")
            ):

                reasons.append(
                    "Dependency fingerprint mismatch"
                )

            manifest = schema_bundle_manifest(issue)

            if canonical_checksum(manifest) != (
                fingerprint["schema_bundle_checksum"]
            ):

                reasons.append(
                    "Schema bundle changed during check"
                )

            installed = {
                item["path"]: item["sha256"]
                for item in manifest["files"]
            }

            seen = set()

            for dependency in dependencies:

                name = dependency["path"]

                if name in seen:

                    reasons.append(
                        "Duplicate dependency: " + name
                    )

                seen.add(name)

                if installed.get(name) != (
                    dependency["sha256"]
                ):

                    reasons.append(
                        "Dependency changed: " + name
                    )

        if not latest.get("validated_by"):

            reasons.append(
                "Missing validator identity"
            )

        if reasons:

            response["status"] = "STALE"

        else:

            response["status"] = "CURRENT"
            response["current"] = True
            response["revalidation_required"] = False

        return response

    except Exception as exc:

        response["status"] = "ERROR"

        reasons.append(
            "Integrity verification failed: "
            + type(exc).__name__
        )

        return response
