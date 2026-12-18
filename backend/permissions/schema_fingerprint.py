import hashlib
import hmac
import json
import re

from backend.permissions.rule_loader import (
    require_read_context,
)

SCHEMA_FINGERPRINT_VERSION = "2.0.0"

SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")

SQL_TOKEN = re.compile(
    r"(?P<space>[ \t\r\n\f]+)"
    r"|(?P<linecomment>--[^\r\n]*)"
    r"|(?P<blockcomment>/\*.*?\*/)"
    r"|(?P<blob>[xX]'(?:[0-9a-fA-F]{2})*')"
    r"|(?P<string>'(?:''|[^'])*')"
    r'|(?P<quoted>"(?:""|[^"])*")'
    r"|(?P<backtick>`(?:``|[^`])*`)"
    r"|(?P<bracket>\[[^\]]*\])"
    r"|(?P<number>0[xX][0-9a-fA-F]+"
    r"|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)"
    r"(?:[eE][+-]?[0-9]+)?)"
    r"|(?P<word>[A-Za-z_\u0080-\U0010ffff]"
    r"[A-Za-z_0-9$\u0080-\U0010ffff]*)"
    r"|(?P<operator>->>|->|<=|>=|<>|!=|=="
    r"|\|\||<<|>>)"
    r"|(?P<symbol>[(),.;+\-*/%<>=~&|])",
    re.DOTALL,
)


class SchemaVerificationError(RuntimeError):
    pass


def canonical_sql(sql):
    if type(sql) is not str or not sql.strip():
        raise SchemaVerificationError(
            "Invalid SQL definition"
        )

    if "\x00" in sql:
        raise SchemaVerificationError(
            "NUL in SQL definition"
        )

    tokens = []
    position = 0

    while position < len(sql):
        match = SQL_TOKEN.match(sql, position)

        if match is None:
            raise SchemaVerificationError(
                "Unsupported SQL token"
            )

        kind = match.lastgroup
        value = match.group()

        # Preserve quoted values, comments,
        # identifiers, operators and token boundaries.
        # Ignore only whitespace between tokens.
        if kind != "space":
            tokens.append((kind, value))

        position = match.end()

    if not tokens:
        raise SchemaVerificationError(
            "Empty SQL token sequence"
        )

    return tuple(tokens)


def schema_inventory(connection):
    require_read_context(connection)

    rows = connection.execute(
        '''
        SELECT type,name,tbl_name,sql
        FROM main.sqlite_master
        WHERE name NOT GLOB 'sqlite_*'
        ORDER BY type,name
        '''
    ).fetchall()

    inventory = []

    for row in rows:
        if len(row) != 4:
            raise SchemaVerificationError(
                "Invalid schema inventory"
            )

        object_type, name, table, sql = row

        if object_type not in (
            "table", "index", "trigger", "view"
        ):
            raise SchemaVerificationError(
                "Unexpected schema object type"
            )

        if any(
            type(value) is not str or not value
            for value in (name, table, sql)
        ):
            raise SchemaVerificationError(
                "Invalid schema object definition"
            )

        inventory.append((
            object_type,
            name,
            table,
            canonical_sql(sql),
        ))

    return tuple(inventory)


def schema_fingerprint(connection):
    payload = json.dumps(
        {
            "version": SCHEMA_FINGERPRINT_VERSION,
            "objects": schema_inventory(connection),
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")

    return hashlib.sha256(payload).hexdigest()


def verify_schema_fingerprint(
    connection, expected_sha256
):
    if (
        type(expected_sha256) is not str
        or SHA256_PATTERN.fullmatch(
            expected_sha256
        ) is None
    ):
        raise SchemaVerificationError(
            "Invalid trusted schema fingerprint"
        )

    try:
        actual = schema_fingerprint(connection)

        if not hmac.compare_digest(
            actual, expected_sha256
        ):
            raise SchemaVerificationError(
                "Schema fingerprint mismatch"
            )

        return True

    except SchemaVerificationError:
        raise

    except Exception as exc:
        raise SchemaVerificationError(
            "Schema verification failed"
        ) from exc
