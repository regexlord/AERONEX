
"""Internal versioned aircraft configuration repository.

Schema installation is explicit. No startup or HTTP side effects.
"""

import json
import uuid
import hashlib
import hmac

from backend.database.transactions import (
    write_transaction,
    read_snapshot,
)
from backend.s1000d.applicability import (
    ApplicabilityError,
    normalize_configuration,
    evaluate_revision_batch,
    _token,
)


CONFIGURATION_VERSION = "1.0.0"
MAX_CONFIGURATION_BYTES = 1024 * 1024


class ConfigurationError(ValueError):
    pass


SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS main.ax_aircraft_configurations (
        id TEXT PRIMARY KEY NOT NULL,
        aircraft_key TEXT NOT NULL,
        version INTEGER NOT NULL CHECK(version > 0),
        payload TEXT NOT NULL,
        checksum TEXT NOT NULL CHECK(length(checksum) = 64),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(aircraft_key, version)
    )
    """,
    """
    CREATE TRIGGER IF NOT EXISTS main.ax_configuration_no_update
    BEFORE UPDATE ON ax_aircraft_configurations
    BEGIN
        SELECT RAISE(ABORT, 'Immutable configuration');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS main.ax_configuration_no_delete
    BEFORE DELETE ON ax_aircraft_configurations
    BEGIN
        SELECT RAISE(ABORT, 'Immutable configuration');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS main.ax_configuration_no_replace
    BEFORE INSERT ON ax_aircraft_configurations
    WHEN EXISTS (
        SELECT 1 FROM ax_aircraft_configurations
        WHERE id = NEW.id
           OR (
               aircraft_key = NEW.aircraft_key
               AND version = NEW.version
           )
    )
    BEGIN
        SELECT RAISE(ABORT, 'Configuration identity already exists');
    END
    """,
)


def install_configuration_schema(connection):
    """Explicit installer inside a caller-owned migration transaction."""

    if not connection.in_transaction:
        raise ConfigurationError("Migration transaction required")

    if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
        raise ConfigurationError("Foreign keys required")

    if connection.execute("PRAGMA main.user_version").fetchone()[0] not in (4, 5):
        raise ConfigurationError("Unsupported database version")

    for statement in SCHEMA:
        connection.execute(statement)

    verify_configuration_schema(connection)


def verify_configuration_schema(connection):
    def normalized(sql):
        return " ".join(
            sql.lower().replace("if not exists", "")
            .replace("main.", "").split()
        )

    names = (
        "ax_aircraft_configurations",
        "ax_configuration_no_update",
        "ax_configuration_no_delete",
        "ax_configuration_no_replace",
    )

    for name, expected in zip(names, SCHEMA):
        row = connection.execute(
            "SELECT sql FROM main.sqlite_master WHERE name=?",
            (name,)
        ).fetchone()

        if row is None or normalized(row[0]) != normalized(expected):
            raise ConfigurationError("Configuration schema mismatch")


def encode_configuration(configuration):
    normalized = normalize_configuration(configuration)

    payload = json.dumps(
        [
            [kind, identifier, sorted(values)]
            for (kind, identifier), values
            in sorted(normalized.items())
        ],
        ensure_ascii=False,
        separators=(",", ":")
    )

    if len(payload.encode("utf-8")) > MAX_CONFIGURATION_BYTES:
        raise ConfigurationError("Configuration too large")

    return payload


def decode_configuration(payload):
    if type(payload) is not str:
        raise ConfigurationError("Invalid stored configuration")

    if len(payload.encode("utf-8")) > MAX_CONFIGURATION_BYTES:
        raise ConfigurationError("Configuration too large")

    try:
        rows = json.loads(payload)

        if type(rows) is not list:
            raise ValueError("Invalid configuration format")

        result = {}

        for row in rows:
            if type(row) is not list or len(row) != 3:
                raise ValueError("Invalid property entry")

            kind, identifier, values = row
            key = (kind, identifier)

            if key in result:
                raise ValueError("Duplicate property")

            result[key] = values

        result = normalize_configuration(result)

        if encode_configuration(result) != payload:
            raise ValueError("Noncanonical configuration")

        return result

    except (ValueError, TypeError, RecursionError) as error:
        raise ConfigurationError(
            "Invalid stored configuration"
        ) from error


def _checksum(identity, aircraft_key, version, payload):
    data = json.dumps(
        [identity, aircraft_key, version, payload],
        ensure_ascii=False,
        separators=(",", ":")
    ).encode("utf-8")

    return hashlib.sha256(data).hexdigest()


def create_configuration_in_transaction(connection, aircraft_key, configuration):
    """Authorized caller supplies an active writable transaction."""
    if not connection.in_transaction:
        raise ConfigurationError("Active transaction required")
    aircraft_key = _token(aircraft_key)
    payload = encode_configuration(configuration)
    verify_configuration_schema(connection)
    version = connection.execute(
        "SELECT COALESCE(MAX(version),0)+1 FROM main.ax_aircraft_configurations WHERE aircraft_key=?",
        (aircraft_key,),
    ).fetchone()[0]
    identity = str(uuid.uuid4())
    checksum = _checksum(identity, aircraft_key, version, payload)
    connection.execute(
        "INSERT INTO main.ax_aircraft_configurations(id,aircraft_key,version,payload,checksum) VALUES(?,?,?,?,?)",
        (identity, aircraft_key, version, payload, checksum),
    )
    return {"id":identity,"aircraft_key":aircraft_key,"version":version,"checksum":checksum}


def save_configuration(connection, aircraft_key, configuration):
    """Internal write operation; external callers require authorization."""

    aircraft_key = _token(aircraft_key)
    payload = encode_configuration(configuration)

    if connection.in_transaction:
        raise ConfigurationError("Idle connection required")

    with write_transaction(connection):
        verify_configuration_schema(connection)

        version = connection.execute(
            """
            SELECT COALESCE(MAX(version), 0) + 1
            FROM main.ax_aircraft_configurations
            WHERE aircraft_key=?
            """,
            (aircraft_key,)
        ).fetchone()[0]

        identity = str(uuid.uuid4())

        checksum = _checksum(
            identity, aircraft_key, version, payload
        )

        connection.execute(
            """
            INSERT INTO main.ax_aircraft_configurations
                (id, aircraft_key, version, payload, checksum)
            VALUES (?, ?, ?, ?, ?)
            """,
            (identity, aircraft_key, version, payload, checksum)
        )

        return {
            "id": identity,
            "aircraft_key": aircraft_key,
            "version": version,
            "checksum": checksum,
        }


def get_configuration(connection, configuration_id):
    configuration_id = _token(configuration_id)

    verify_configuration_schema(connection)

    row = connection.execute(
        """
        SELECT id, aircraft_key, version, payload, checksum
        FROM main.ax_aircraft_configurations
        WHERE id=?
        """,
        (configuration_id,)
    ).fetchone()

    if row is None:
        raise ConfigurationError("Configuration not found")

    identity, aircraft_key, version, payload, checksum = row

    expected = _checksum(
        identity, aircraft_key, version, payload
    )

    if not hmac.compare_digest(expected, checksum):
        raise ConfigurationError("Configuration checksum mismatch")

    return {
        "id": identity,
        "aircraft_key": aircraft_key,
        "version": version,
        "checksum": checksum,
        "properties": decode_configuration(payload),
    }


def evaluate_saved_configuration(
    connection, configuration_id, revision_ids
):
    """Internal read operation. Authorization belongs to service layer."""

    with read_snapshot(connection):
        configuration = get_configuration(
            connection, configuration_id
        )

        return evaluate_revision_batch(
            connection,
            revision_ids,
            configuration["properties"]
        )
