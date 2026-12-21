from pathlib import Path
import re

SCHEMA_ROOT = Path(__file__).resolve().parent / "schemas"

SUPPORTED_ISSUES = {
    "4.1": "issue_4_1",
    "4.2": "issue_4_2",
    "5.0": "issue_5_0",
    "6.0": "issue_6_0"
}


class SchemaRegistryError(ValueError):
    pass


def get_issue_directory(issue):
    if issue not in SUPPORTED_ISSUES:
        raise SchemaRegistryError("Unsupported S1000D issue")

    root = SCHEMA_ROOT.resolve()
    directory = (root / SUPPORTED_ISSUES[issue]).resolve()

    if not directory.is_relative_to(root):
        raise SchemaRegistryError("Invalid schema directory")

    return directory


def discover_schemas(issue):
    directory = get_issue_directory(issue)

    if not directory.is_dir():
        return []

    schemas = []

    for path in directory.rglob("*.xsd"):
        if not path.is_file():
            continue

        resolved = path.resolve()

        if not resolved.is_relative_to(directory):
            continue

        schemas.append(path.relative_to(directory).as_posix())

    return sorted(schemas)


def resolve_schema(issue, schema_name):
    if not isinstance(schema_name, str):
        raise SchemaRegistryError("Invalid schema name")

    if not re.fullmatch(r"[A-Za-z0-9_-]+[.]xsd", schema_name):
        raise SchemaRegistryError("Invalid schema name")

    directory = get_issue_directory(issue)

    matches = [
        directory / name
        for name in discover_schemas(issue)
        if Path(name).name == schema_name
    ]

    if not matches:
        raise SchemaRegistryError(
            "Schema not installed: " + issue + "/" + schema_name
        )

    if len(matches) > 1:
        raise SchemaRegistryError(
            "Ambiguous schema name: " + schema_name
        )

    path = matches[0].resolve()

    if not path.is_relative_to(directory):
        raise SchemaRegistryError("Schema path escapes registry")

    return path


def list_installed_schemas(issue):
    return discover_schemas(issue)


def registry_status():
    return {
        issue: {
            "directory": str(get_issue_directory(issue)),
            "schema_count": len(list_installed_schemas(issue))
        }
        for issue in SUPPORTED_ISSUES
    }
