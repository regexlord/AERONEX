
import pytest

from contextlib import closing

from backend.database.db import db
from backend.database.provider import sqlite3
from backend.database.transactions import write_transaction
from backend.database.audit_integration_v5 import (
    migrate_v4_to_v5,
    verify_v5,
)
from backend.s1000d.configuration import (
    ConfigurationError,
    install_configuration_schema,
    verify_configuration_schema,
    save_configuration,
    get_configuration,
    evaluate_saved_configuration,
)
from backend.s1000d.repository import store_data_module
from backend.s1000d.applicability import ApplicabilityResult as R
from test_s1000d_configuration_integration import make_document


@pytest.fixture
def v5():
    with closing(db()) as c:

        version = c.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0]

        assert version in (4, 5)

        with write_transaction(c):
            if version == 4:
                migrate_v4_to_v5(c)

            verify_v5(c)
            install_configuration_schema(c)

        yield c


def test_v5_schema_installation(v5):
    assert v5.execute(
        "PRAGMA main.user_version"
    ).fetchone()[0] == 5

    verify_configuration_schema(v5)

    with write_transaction(v5):
        verify_v5(v5)
        install_configuration_schema(v5)
        verify_v5(v5)


def test_v5_configuration_roundtrip(v5):
    saved = save_configuration(
        v5,
        "D1-TEST-AIRCRAFT",
        {("prodattr", "platform"): "TB2"}
    )

    result = get_configuration(v5, saved["id"])

    assert result["checksum"] == saved["checksum"]

    assert result["properties"] == {
        ("prodattr", "platform"): frozenset({"TB2"})
    }


def test_v5_configuration_history(v5):
    first = save_configuration(
        v5, "D1-HISTORY",
        {("prodattr", "platform"): "TB2"}
    )

    second = save_configuration(
        v5, "D1-HISTORY",
        {("prodattr", "platform"): "AKINCI"}
    )

    assert second["version"] == first["version"] + 1

    assert get_configuration(
        v5, first["id"]
    )["properties"][("prodattr", "platform")] == {"TB2"}


@pytest.mark.parametrize("operation", [
    "UPDATE", "DELETE", "REPLACE"
])
def test_v5_immutability(v5, operation):
    saved = save_configuration(v5, "D1-IMMUTABLE", {})

    with pytest.raises(sqlite3.IntegrityError):
        with write_transaction(v5):

            if operation == "UPDATE":
                v5.execute(
                    "UPDATE main.ax_aircraft_configurations "
                    "SET payload='[]' WHERE id=?",
                    (saved["id"],)
                )

            elif operation == "DELETE":
                v5.execute(
                    "DELETE FROM main.ax_aircraft_configurations "
                    "WHERE id=?",
                    (saved["id"],)
                )

            else:
                v5.execute(
                    "INSERT OR REPLACE INTO "
                    "main.ax_aircraft_configurations "
                    "SELECT * FROM main.ax_aircraft_configurations "
                    "WHERE id=?",
                    (saved["id"],)
                )

    assert get_configuration(
        v5, saved["id"]
    )["checksum"] == saved["checksum"]


def test_v5_revision_matching(v5):
    first = store_data_module(
        v5, make_document("TB2", "095")
    )

    second = store_data_module(
        v5, make_document("AKINCI", "096")
    )

    config = save_configuration(
        v5, "D1-MATCH",
        {("prodattr", "platform"): "TB2"}
    )

    assert evaluate_saved_configuration(
        v5,
        config["id"],
        [first["revision_id"], second["revision_id"]]
    ) == {
        first["revision_id"]: R.APPLICABLE,
        second["revision_id"]: R.NOT_APPLICABLE,
    }


def test_audit_chain_preservation(v5):
    with write_transaction(v5):
        before = verify_v5(v5)

    saved = save_configuration(
        v5, "D1-AUDIT-CHECK", {}
    )

    get_configuration(v5, saved["id"])

    with write_transaction(v5):
        after = verify_v5(v5)

    assert before == after


def test_v5_database_integrity(v5):
    assert v5.execute(
        "PRAGMA main.integrity_check"
    ).fetchone()[0] == "ok"

    assert not v5.execute(
        "PRAGMA main.foreign_key_check"
    ).fetchall()

    with write_transaction(v5):
        verify_v5(v5)
