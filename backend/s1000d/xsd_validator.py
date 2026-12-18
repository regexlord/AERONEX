from pathlib import Path

from backend.s1000d.fingerprinting import (
    sha256_bytes,
    canonical_checksum,
    schema_bundle_manifest,
    fingerprint_schema
)

VALIDATION_ENGINE_VERSION = "2.0.0"

from urllib.parse import urlparse, unquote
from urllib.request import url2pathname
from lxml import etree
from defusedxml import ElementTree

from backend.s1000d.secure_xml import (
    parse_secure_xml,
    SecureXMLError
)

from backend.s1000d.schema_registry import (
    resolve_schema,
    get_issue_directory,
    SchemaRegistryError,
)

MAX_XML_SIZE = 20 * 1024 * 1024


class XSDValidationError(ValueError):
    pass


def secure_parser():
    return etree.XMLParser(
        resolve_entities=False,
        load_dtd=False,
        no_network=True,
        recover=False,
        huge_tree=False,
    )


def check_xml(data):
    if not isinstance(data, bytes):
        raise XSDValidationError("XML input must be bytes")

    if not data:
        raise XSDValidationError("Empty XML input")

    if len(data) > MAX_XML_SIZE:
        raise XSDValidationError("XML size limit exceeded")

    try:
        ElementTree.fromstring(
            data,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except Exception as exc:
        raise XSDValidationError(
            "Unsafe or malformed XML"
        ) from exc


class LocalSchemaResolver(etree.Resolver):

    def __init__(self, directory):
        self.directory = Path(directory).resolve()
        self.dependencies = {}

    def record_dependency(self, path, data):

        relative_name = path.relative_to(
            self.directory
        ).as_posix()

        checksum = sha256_bytes(data)

        previous = self.dependencies.get(relative_name)

        if previous is not None and previous != checksum:
            raise OSError(
                "Schema changed during validation"
            )

        self.dependencies[relative_name] = checksum


    def resolve(self, url, public_id, context):
        try:
            raw = str(url)

            allowed_urls = {
                "http://www.w3.org/2001/xml.xsd",
                "https://www.w3.org/2001/xml.xsd"
            }

            if raw in allowed_urls:
                dependency = (
                    self.directory / "w3c" / "xml.xsd"
                ).resolve()

                if not dependency.is_relative_to(self.directory):
                    raise OSError("Dependency path escape blocked")

                if not dependency.is_file():
                    raise OSError("Local W3C dependency missing")

                data = dependency.read_bytes()

                import hashlib

                expected = (
                    "61960fb3131e38022caad5360e2f33a"
                    "3382578ab3c80cd58bd74320ede61b20c"
                )

                if hashlib.sha256(data).hexdigest() != expected:
                    raise OSError("W3C integrity check failed")

                check_xml(data)
                self.record_dependency(dependency, data)

                return self.resolve_string(
                    data,
                    context,
                    base_url=dependency.as_uri()
                )

            raw = unquote(raw)

            if raw.startswith(("//", chr(92))):
                raise OSError("Network path blocked")

            candidate = Path(raw)

            if candidate.is_absolute():
                path = candidate
            else:
                parsed = urlparse(raw)

                if parsed.scheme not in ("", "file"):
                    raise OSError("External schema access blocked")

                if parsed.netloc:
                    raise OSError("Remote schema access blocked")

                if parsed.scheme == "file":
                    path = Path(url2pathname(parsed.path))
                else:
                    path = self.directory / raw

            path = path.resolve()

            if not path.is_relative_to(self.directory):
                raise OSError("Schema path outside registry")

            if path.suffix.lower() != ".xsd":
                raise OSError("Invalid schema resource")

            if not path.is_file():
                raise OSError("Schema resource not found")

            data = path.read_bytes()
            check_xml(data)
            self.record_dependency(path, data)

            return self.resolve_string(
                data,
                context,
                base_url=path.as_uri(),
            )

        except Exception as exc:
            raise OSError(
                "Schema resolution blocked: " + str(exc)
            ) from exc


def error_details(error_log):
    return [
        {
            "line": entry.line,
            "column": entry.column,
            "level": entry.level_name,
            "message": entry.message,
        }
        for entry in error_log
    ]


def validate_xsd(data, issue, schema_name):

    try:
        document, xml_metadata = parse_secure_xml(data)

    except SecureXMLError as exc:
        raise XSDValidationError(
            "Unsafe or malformed XML"
        ) from exc

    schema_path = resolve_schema(issue, schema_name)
    directory = get_issue_directory(issue)

    initial_fingerprint = fingerprint_schema(
        issue, schema_name
    )

    resolver = LocalSchemaResolver(directory)

    parser = secure_parser()
    parser.resolvers.add(resolver)

    try:
        schema_data = schema_path.read_bytes()
        check_xml(schema_data)

        if sha256_bytes(schema_data) != (
            initial_fingerprint["schema_checksum"]
        ):
            raise XSDValidationError(
                "Main schema changed before validation"
            )

        schema_document = etree.fromstring(
            schema_data,
            parser=parser,
            base_url=schema_path.as_uri(),
        )

        schema = etree.XMLSchema(schema_document)

    except Exception as exc:
        raise XSDValidationError(
            "Schema loading failed: " + str(exc)
        ) from exc

    passed = schema.validate(document.getroottree())

    final_manifest = schema_bundle_manifest(issue)

    final_bundle_checksum = canonical_checksum(
        final_manifest
    )

    if final_bundle_checksum != (
        initial_fingerprint["schema_bundle_checksum"]
    ):
        raise XSDValidationError(
            "Schema bundle changed during validation"
        )

    manifest_files = {
        item["path"]: item["sha256"]
        for item in final_manifest["files"]
    }

    for name, checksum in resolver.dependencies.items():

        if manifest_files.get(name) != checksum:
            raise XSDValidationError(
                "Schema dependency integrity mismatch"
            )

    dependencies = [
        {
            "path": name,
            "sha256": checksum
        }
        for name, checksum in sorted(
            resolver.dependencies.items()
        )
    ]

    provenance = {
        "document_checksum": sha256_bytes(data),
        "schema_checksum": sha256_bytes(schema_data),
        "schema_bundle_checksum": final_bundle_checksum,
        "schema_dependencies": dependencies,
        "dependency_count": len(dependencies),
        "dependency_checksum": canonical_checksum(
            dependencies
        ),
        "engine_version": VALIDATION_ENGINE_VERSION,
        "fingerprint_version":
            initial_fingerprint["fingerprint_version"],
        "lxml_version": ".".join(
            map(str, etree.LXML_VERSION)
        ),
        "libxml_version": ".".join(
            map(str, etree.LIBXML_VERSION)
        )
    }

    return {
        "validation_type": "xsd",
        "standard_issue": issue,
        "schema_name": schema_name,
        "valid": passed,
        "result": "passed" if passed else "failed",
        "errors": error_details(schema.error_log),
        "provenance": provenance,
    }
