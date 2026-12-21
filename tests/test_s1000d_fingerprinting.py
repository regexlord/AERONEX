
import hashlib
import pytest

from backend.s1000d import schema_registry

from backend.s1000d.fingerprinting import (
    sha256_bytes,
    sha256_file,
    canonical_checksum,
    schema_bundle_manifest,
    fingerprint_schema,
    FingerprintError
)


@pytest.fixture
def registry(tmp_path, monkeypatch):

    root = tmp_path / "schemas"
    directory = root / "issue_5_0"

    directory.mkdir(parents=True)

    (directory / "main.xsd").write_bytes(
        b"main schema"
    )

    (directory / "dependency.xsd").write_bytes(
        b"dependency schema"
    )

    monkeypatch.setattr(
        schema_registry,
        "SCHEMA_ROOT",
        root
    )

    return directory


def test_sha256_bytes():

    assert sha256_bytes(b"AERONEX") == (
        hashlib.sha256(b"AERONEX").hexdigest()
    )


def test_invalid_bytes():

    with pytest.raises(FingerprintError):
        sha256_bytes("AERONEX")


def test_sha256_file(registry):

    path = registry / "main.xsd"

    assert sha256_file(path) == (
        sha256_bytes(path.read_bytes())
    )


def test_canonical_order():

    assert canonical_checksum(
        {"a": 1, "b": 2}
    ) == canonical_checksum(
        {"b": 2, "a": 1}
    )


def test_manifest_count(registry):

    result = schema_bundle_manifest("5.0")

    assert len(result["files"]) == 2


def test_manifest_order(registry):

    result = schema_bundle_manifest("5.0")

    names = [
        item["path"]
        for item in result["files"]
    ]

    assert names == sorted(names)


def test_fingerprint_repeatability(registry):

    assert fingerprint_schema(
        "5.0", "main.xsd"
    ) == fingerprint_schema(
        "5.0", "main.xsd"
    )


def test_main_schema_change(registry):

    before = fingerprint_schema(
        "5.0", "main.xsd"
    )

    (registry / "main.xsd").write_bytes(
        b"updated main schema"
    )

    after = fingerprint_schema(
        "5.0", "main.xsd"
    )

    assert before["schema_checksum"] != (
        after["schema_checksum"]
    )

    assert before["schema_bundle_checksum"] != (
        after["schema_bundle_checksum"]
    )


def test_dependency_change(registry):

    before = fingerprint_schema(
        "5.0", "main.xsd"
    )

    (registry / "dependency.xsd").write_bytes(
        b"updated dependency"
    )

    after = fingerprint_schema(
        "5.0", "main.xsd"
    )

    assert before["schema_checksum"] == (
        after["schema_checksum"]
    )

    assert before["schema_bundle_checksum"] != (
        after["schema_bundle_checksum"]
    )


def test_added_schema(registry):

    before = fingerprint_schema(
        "5.0", "main.xsd"
    )

    (registry / "additional.xsd").write_bytes(
        b"additional schema"
    )

    after = fingerprint_schema(
        "5.0", "main.xsd"
    )

    assert after["schema_count"] == 3

    assert before["schema_bundle_checksum"] != (
        after["schema_bundle_checksum"]
    )


def test_removed_schema(registry):

    before = fingerprint_schema(
        "5.0", "main.xsd"
    )

    (registry / "dependency.xsd").unlink()

    after = fingerprint_schema(
        "5.0", "main.xsd"
    )

    assert after["schema_count"] == 1

    assert before["schema_bundle_checksum"] != (
        after["schema_bundle_checksum"]
    )


def test_nested_dependency(registry):

    folder = registry / "w3c"
    folder.mkdir()

    (folder / "xml.xsd").write_bytes(
        b"xml dependency"
    )

    result = schema_bundle_manifest("5.0")

    assert any(
        item["path"] == "w3c/xml.xsd"
        for item in result["files"]
    )


def test_empty_registry(registry):

    for path in registry.glob("*.xsd"):
        path.unlink()

    with pytest.raises(FingerprintError):
        schema_bundle_manifest("5.0")
