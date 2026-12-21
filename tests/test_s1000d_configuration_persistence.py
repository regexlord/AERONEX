
import pytest

from contextlib import closing

from backend.database.db import db
from backend.database.provider import sqlite3
from backend.database.transactions import write_transaction

from backend.s1000d.configuration import (
    ConfigurationError,
    install_configuration_schema,
    verify_configuration_schema,
    save_configuration,
    get_configuration,
    evaluate_saved_configuration,
    encode_configuration,
    decode_configuration,
)
from backend.s1000d.repository import store_data_module
from backend.s1000d.applicability import ApplicabilityResult as R
from test_s1000d_configuration_integration import make_document


@pytest.fixture
def connection():
    with closing(db()) as c:
        with write_transaction(c):
            install_configuration_schema(c)

        yield c


def test_installation_idempotent(connection):
    with write_transaction(connection):
        install_configuration_schema(connection)

    verify_configuration_schema(connection)


def test_installer_requires_transaction(connection):
    with pytest.raises(ConfigurationError):
        install_configuration_schema(connection)


def test_roundtrip(connection):
    saved = save_configuration(
        connection,
        "TEST-AIRCRAFT-01",
        {("prodattr", "platform"): "TB2"}
    )

    with closing(db()) as reopened:
        result = get_configuration(reopened, saved["id"])

    assert result["checksum"] == saved["checksum"]
    assert result["properties"] == {
        ("prodattr", "platform"): frozenset({"TB2"})
    }


def test_version_history(connection):
    first = save_configuration(
        connection, "TEST-HISTORY",
        {("prodattr", "platform"): "TB2"}
    )

    second = save_configuration(
        connection, "TEST-HISTORY",
        {("prodattr", "platform"): "AKINCI"}
    )

    assert second["version"] == first["version"] + 1
    assert second["id"] != first["id"]

    assert get_configuration(
        connection, first["id"]
    )["properties"][("prodattr", "platform")] == {"TB2"}


@pytest.mark.parametrize("operation", [
    "UPDATE",
    "DELETE",
    "REPLACE",
])
def test_immutable_configuration(connection, operation):
    saved = save_configuration(
        connection, "TEST-IMMUTABLE", {}
    )

    with pytest.raises(sqlite3.IntegrityError):
        with write_transaction(connection):
            if operation == "UPDATE":
                connection.execute(
                    "UPDATE ax_aircraft_configurations "
                    "SET payload='[]' WHERE id=?",
                    (saved["id"],)
                )

            elif operation == "DELETE":
                connection.execute(
                    "DELETE FROM ax_aircraft_configurations "
                    "WHERE id=?",
                    (saved["id"],)
                )

            else:
                connection.execute(
                    "INSERT OR REPLACE INTO ax_aircraft_configurations "
                    "SELECT * FROM ax_aircraft_configurations WHERE id=?",
                    (saved["id"],)
                )

    assert get_configuration(
        connection, saved["id"]
    )["checksum"] == saved["checksum"]


def test_missing_configuration(connection):
    with pytest.raises(ConfigurationError):
        get_configuration(connection, "nonexistent")


def test_canonical_serialization():
    first = {
        ("prodattr", "platform"): ["TB2", "TB3"],
        ("condition", "weather"): "dry",
    }

    second = {
        ("condition", "weather"): "dry",
        ("prodattr", "platform"): ["TB3", "TB2"],
    }

    assert encode_configuration(first) == encode_configuration(second)

    assert decode_configuration(
        encode_configuration(first)
    )[("prodattr", "platform")] == {"TB2", "TB3"}


@pytest.mark.parametrize("payload", [
    "{}",
    "null",
    '[["prodattr","x",["A"]],["prodattr","x",["B"]]]',
])
def test_invalid_payload(payload):
    with pytest.raises(ConfigurationError):
        decode_configuration(payload)


def test_saved_configuration_matching(connection):
    first = store_data_module(
        connection, make_document("TB2", "093")
    )

    second = store_data_module(
        connection, make_document("AKINCI", "094")
    )

    config = save_configuration(
        connection,
        "TEST-MATCH",
        {("prodattr", "platform"): "TB2"}
    )

    assert evaluate_saved_configuration(
        connection,
        config["id"],
        [first["revision_id"], second["revision_id"]]
    ) == {
        first["revision_id"]: R.APPLICABLE,
        second["revision_id"]: R.NOT_APPLICABLE,
    }

    assert not connection.in_transaction


def test_schema_version_preserved(connection):
    before = connection.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0]

    with write_transaction(connection):
        install_configuration_schema(connection)

    after = connection.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0]

    assert before == after
    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()
