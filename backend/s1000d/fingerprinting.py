
import hashlib
import json

from pathlib import Path

from backend.s1000d.schema_registry import (
    get_issue_directory,
    resolve_schema,
    discover_schemas
)


FINGERPRINT_VERSION = "1.0.0"


class FingerprintError(ValueError):
    pass


def sha256_bytes(data):

    if not isinstance(data, bytes):
        raise FingerprintError("Expected bytes")

    return hashlib.sha256(data).hexdigest()


def sha256_file(path):

    path = Path(path)

    digest = hashlib.sha256()

    with path.open("rb") as stream:

        for block in iter(
            lambda: stream.read(65536),
            b""
        ):

            digest.update(block)

    return digest.hexdigest()


def canonical_checksum(value):

    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True
    ).encode("utf-8")

    return sha256_bytes(encoded)


def schema_bundle_manifest(issue):

    directory = get_issue_directory(issue)

    files = discover_schemas(issue)

    if not files:
        raise FingerprintError(
            "No installed schemas"
        )

    manifest = []

    for relative_name in sorted(files):

        path = (
            directory / relative_name
        ).resolve()

        if not path.is_relative_to(directory):
            raise FingerprintError(
                "Schema path outside registry"
            )

        if not path.is_file():
            raise FingerprintError(
                "Schema file missing"
            )

        manifest.append({
            "path": relative_name,
            "sha256": sha256_file(path)
        })

    return {
        "standard_issue": issue,
        "fingerprint_version": FINGERPRINT_VERSION,
        "files": manifest
    }


def fingerprint_schema(issue, schema_name):

    directory = get_issue_directory(issue)

    path = resolve_schema(
        issue,
        schema_name
    )

    manifest = schema_bundle_manifest(issue)

    relative_name = path.relative_to(
        directory
    ).as_posix()

    matches = [
        item for item in manifest["files"]
        if item["path"] == relative_name
    ]

    if len(matches) != 1:
        raise FingerprintError(
            "Main schema missing from manifest"
        )

    return {
        "standard_issue": issue,
        "schema_name": schema_name,
        "schema_path": relative_name,
        "schema_checksum": matches[0]["sha256"],
        "schema_bundle_checksum":
            canonical_checksum(manifest),
        "schema_count": len(manifest["files"]),
        "fingerprint_version": FINGERPRINT_VERSION
    }
