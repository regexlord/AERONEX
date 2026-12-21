
from backend.database.provider import sqlite3
from contextlib import contextmanager

import pytest

from backend.database.transactions import (
    read_transaction,
    write_transaction
)

from backend.s1000d import validation_freshness

from backend.s1000d.revision import (
    check_release_readiness
)

from backend.s1000d.validation_history import (
    get_validation_history,
    get_latest_validation,
    get_validation_summary,
    ValidationHistoryError
)

from backend.s1000d.validation_persistence import (
    validate_revision
)

from backend.s1000d.validation_freshness import (
    check_validation_freshness
)

from test_s1000d_validation_history import environment


pytestmark = [
    pytest.mark.integration,
    pytest.mark.s1000d
]


OPERATIONS = [
    "release_readiness",
    "validation_history",
    "latest_validation",
    "validation_summary",
    "validation_freshness"
]


def query_only(connection):

    return connection.execute(
        "PRAGMA query_only"
    ).fetchone()[0]


def connection_state(connection):

    return (
        connection.in_transaction,
        query_only(connection)
    )


@contextmanager
def observe_selects(connection):

    observations = []
    errors = []
    inspecting = False

    def trace(statement):

        nonlocal inspecting

        sql = " ".join(
            statement.lower().split()
        )

        if inspecting:
            return

        if not sql.startswith("select"):
            return

        inspecting = True

        try:

            observations.append({
                "sql": sql,
                "transaction": connection.in_transaction,
                "query_only": query_only(connection)
            })

        except Exception as exc:

            errors.append(exc)

        finally:

            inspecting = False

    connection.set_trace_callback(trace)

    try:

        yield observations

    finally:

        connection.set_trace_callback(None)

        assert not errors


def assert_select_states(observations, expected):

    assert observations

    for observation in observations:

        actual = (
            observation["transaction"],
            observation["query_only"]
        )

        assert actual == expected, observation


def prepare_validation(environment):

    connection, revision_id, actor = environment

    result = validate_revision(
        connection,
        revision_id,
        actor
    )

    assert result["result"] == "passed"

    assert connection_state(connection) == (
        False, 0
    )

    return result


def invoke_operation(environment, operation):

    connection, revision_id, actor = environment

    if operation == "release_readiness":

        return check_release_readiness(
            connection,
            revision_id
        )

    if operation == "validation_history":

        return get_validation_history(
            connection,
            revision_id,
            actor
        )

    if operation == "latest_validation":

        return get_latest_validation(
            connection,
            revision_id,
            actor
        )

    if operation == "validation_summary":

        return get_validation_summary(
            connection,
            revision_id,
            actor
        )

    if operation == "validation_freshness":

        return check_validation_freshness(
            connection,
            revision_id,
            actor
        )

    raise AssertionError(
        "Unknown operation: " + operation
    )


def assert_operation_result(
    operation,
    result,
    validation
):

    assert result is not None

    if operation == "validation_history":

        assert any(
            row["id"] == validation["validation_id"]
            for row in result
        )

    elif operation == "latest_validation":

        assert result["id"] == (
            validation["validation_id"]
        )

    elif operation == "validation_summary":

        assert result["total"] >= 2

        assert result["total"] == (
            result["passed"]
            + result["failed"]
            + result["warning"]
        )

        assert result["latest_xsd"]["id"] == (
            validation["validation_id"]
        )

    elif operation == "validation_freshness":

        assert result["status"] == "CURRENT"
        assert result["current"] is True


@pytest.mark.parametrize(
    "operation",
    OPERATIONS
)
def test_s1000d_independent_read_snapshot(
    environment,
    operation
):

    connection, _, _ = environment

    validation = prepare_validation(environment)

    assert connection_state(connection) == (
        False, 0
    )

    changes_before = connection.total_changes

    with observe_selects(connection) as observations:

        result = invoke_operation(
            environment,
            operation
        )

    assert_operation_result(
        operation,
        result,
        validation
    )

    assert_select_states(
        observations,
        (True, 1)
    )

    assert connection_state(connection) == (
        False, 0
    )

    assert connection.total_changes == changes_before

    assert connection.execute(
        "SELECT 1"
    ).fetchone()[0] == 1


@pytest.mark.parametrize(
    "operation",
    OPERATIONS
)
def test_s1000d_borrowed_read_snapshot(
    environment,
    operation
):

    connection, _, _ = environment

    validation = prepare_validation(environment)

    with read_transaction(connection):

        assert connection_state(connection) == (
            True, 1
        )

        with observe_selects(connection) as observations:

            result = invoke_operation(
                environment,
                operation
            )

        assert_operation_result(
            operation,
            result,
            validation
        )

        assert_select_states(
            observations,
            (True, 1)
        )

        assert connection_state(connection) == (
            True, 1
        )

        with pytest.raises(sqlite3.OperationalError):

            connection.execute(
                "CREATE TABLE forbidden_probe(id INTEGER)"
            )

    assert connection_state(connection) == (
        False, 0
    )


@pytest.mark.parametrize(
    "operation",
    OPERATIONS
)
def test_s1000d_borrowed_write_snapshot(
    environment,
    operation
):

    connection, _, _ = environment

    validation = prepare_validation(environment)

    class RollbackProbe(Exception):
        pass

    with pytest.raises(RollbackProbe):

        with write_transaction(connection):

            connection.execute(
                "CREATE TABLE snapshot_owner_probe(id INTEGER)"
            )

            connection.execute(
                "INSERT INTO snapshot_owner_probe VALUES (1)"
            )

            with observe_selects(connection) as observations:

                result = invoke_operation(
                    environment,
                    operation
                )

            assert_operation_result(
                operation,
                result,
                validation
            )

            assert_select_states(
                observations,
                (True, 0)
            )

            assert connection_state(connection) == (
                True, 0
            )

            assert connection.execute(
                "SELECT id FROM snapshot_owner_probe"
            ).fetchone()[0] == 1

            connection.execute(
                "INSERT INTO snapshot_owner_probe VALUES (2)"
            )

            raise RollbackProbe()

    assert connection_state(connection) == (
        False, 0
    )

    assert connection.execute(
        "SELECT name FROM sqlite_master WHERE name=?",
        ("snapshot_owner_probe",)
    ).fetchone() is None


@pytest.mark.parametrize(
    "ownership,expected_external_state",
    [
        ("independent", (False, 0)),
        ("borrowed_read", (True, 1)),
        ("borrowed_write", (True, 0))
    ]
)
def test_freshness_fingerprint_snapshot_boundary(
    environment,
    monkeypatch,
    ownership,
    expected_external_state
):

    connection, revision_id, actor = environment

    prepare_validation(environment)

    observations = []

    expected_database_state = (
        (True, 0)
        if ownership == "borrowed_write"
        else (True, 1)
    )

    def observe(name):

        original = getattr(
            validation_freshness,
            name
        )

        def wrapper(*args, **kwargs):

            observations.append((
                name,
                connection_state(connection)
            ))

            return original(*args, **kwargs)

        monkeypatch.setattr(
            validation_freshness,
            name,
            wrapper
        )

    for name in (
        "require_admin",
        "get_latest_validation",
        "get_revision_xml",
        "resolve_document_schema",
        "fingerprint_schema"
    ):

        observe(name)

    def check():

        result = check_validation_freshness(
            connection,
            revision_id,
            actor
        )

        assert result["status"] == "CURRENT"
        assert result["current"] is True

    if ownership == "independent":

        check()

    else:

        manager = (
            read_transaction
            if ownership == "borrowed_read"
            else write_transaction
        )

        with manager(connection):

            check()

            assert connection_state(connection) == (
                expected_external_state
            )

    assert observations == [
        ("require_admin", expected_database_state),
        ("get_latest_validation", expected_database_state),
        ("get_revision_xml", expected_database_state),
        ("resolve_document_schema", expected_external_state),
        ("fingerprint_schema", expected_external_state)
    ]

    assert connection_state(connection) == (
        False, 0
    )


def test_freshness_not_validated_releases_snapshot(
    environment,
    monkeypatch
):

    connection, revision_id, actor = environment

    external_calls = []

    def unexpected_fingerprint(*args, **kwargs):

        external_calls.append(True)

        raise AssertionError(
            "Fingerprint called without XSD validation"
        )

    monkeypatch.setattr(
        validation_freshness,
        "fingerprint_schema",
        unexpected_fingerprint
    )

    with observe_selects(connection) as observations:

        result = check_validation_freshness(
            connection,
            revision_id,
            actor
        )

    assert result["status"] == "NOT_VALIDATED"

    assert result["current"] is False

    assert not external_calls

    assert_select_states(
        observations,
        (True, 1)
    )

    assert connection_state(connection) == (
        False, 0
    )


@pytest.mark.parametrize(
    "ownership",
    ["independent", "borrowed_read"]
)
def test_s1000d_snapshot_exception_cleanup(
    environment,
    ownership
):

    connection, revision_id, actor = environment

    def invalid_history():

        with pytest.raises(ValidationHistoryError):

            get_validation_history(
                connection,
                revision_id,
                actor,
                limit=0
            )

    if ownership == "independent":

        invalid_history()

        assert connection_state(connection) == (
            False, 0
        )

    else:

        with read_transaction(connection):

            invalid_history()

            assert connection_state(connection) == (
                True, 1
            )

            result = get_validation_history(
                connection,
                revision_id,
                actor
            )

            assert result

    assert connection_state(connection) == (
        False, 0
    )

    with write_transaction(connection):

        connection.execute(
            "CREATE TABLE snapshot_cleanup_probe(id INTEGER)"
        )

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert not connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()
