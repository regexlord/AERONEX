from contextlib import closing
from importlib import import_module

import pytest

from backend.database.db import db


documents_module = import_module(
    "backend.documents.routes"
)

pytestmark = pytest.mark.integration

CONTENT = b"AERONEX atomicity test document."


class InjectedAuditError(RuntimeError):
    pass


@pytest.fixture
def environment(api_client):

    client = api_client["client"]
    database = api_client["database"]
    files = api_client["files"]

    response = client.post(
        "/api/login",
        json={
            "name": "testadmin",
            "password": api_client["password"]
        }
    )

    assert response.status_code == 200

    response = client.post(
        "/api/records",
        json={
            "code": "ATOMICDOC",
            "title": "Atomic Document Root",
            "kind": "topic"
        }
    )

    assert response.status_code == 200

    return {
        "client": client,
        "database": database,
        "files": files
    }


def snapshot(environment):

    with closing(db(environment["database"])) as connection:

        result = {}

        for table, order in [
            ("records", "id"),
            ("audit_logs", "event_id"),
            ("user_permissions", "id"),
            ("users", "name")
        ]:

            result[table] = [
                tuple(row)
                for row in connection.execute(
                    f"SELECT * FROM {table} ORDER BY {order}"
                )
            ]

    result["files"] = {
        file.relative_to(environment["files"]).as_posix():
        file.read_bytes()
        for file in environment["files"].rglob("*")
        if file.is_file()
    }

    return result


def assert_integrity(environment):

    with closing(db(environment["database"])) as connection:

        assert [
            tuple(row)
            for row in connection.execute(
                "PRAGMA integrity_check"
            )
        ] == [("ok",)]

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []


def get_record(environment, title):

    with closing(db(environment["database"])) as connection:

        row = connection.execute(
            "SELECT * FROM records WHERE title=?",
            (title,)
        ).fetchone()

        return dict(row) if row else None


def upload_document(environment, title="Atomic File"):

    return environment["client"].post(
        "/api/upload",
        data={
            "code": "ATOMICDOC",
            "title": title,
            "kind": "document"
        },
        files={
            "file": (
                "atomic.txt",
                CONTENT,
                "text/plain"
            )
        }
    )


def inject_failure(
    patch,
    environment,
    before,
    expected_action,
    failure_stage,
    record_delta,
    permission_delta=0,
    file_delta=0
):

    original_log_event = documents_module.log_event

    calls = []

    def failing_audit(connection, *args, **kwargs):

        assert connection.in_transaction
        assert kwargs["module"] == "documents"
        assert kwargs["action"] == expected_action

        calls.append(kwargs["action"])

        assert connection.execute(
            "SELECT COUNT(*) FROM records"
        ).fetchone()[0] == (
            len(before["records"]) + record_delta
        )

        assert connection.execute(
            "SELECT COUNT(*) FROM user_permissions"
        ).fetchone()[0] == (
            len(before["user_permissions"])
            + permission_delta
        )

        current_files = {
            file.relative_to(
                environment["files"]
            ).as_posix(): file.read_bytes()
            for file in environment["files"].rglob("*")
            if file.is_file()
        }

        assert len(current_files) == (
            len(before["files"]) + file_delta
        )

        for name, content in before["files"].items():

            assert current_files[name] == content

        if file_delta == 1:

            new_files = (
                set(current_files) - set(before["files"])
            )

            assert len(new_files) == 1

            assert current_files[
                next(iter(new_files))
            ] == CONTENT

        if failure_stage == "after-audit":

            original_log_event(
                connection,
                *args,
                **kwargs
            )

            assert connection.in_transaction

            assert connection.execute(
                "SELECT COUNT(*) FROM audit_logs"
            ).fetchone()[0] == (
                len(before["audit_logs"]) + 1
            )

        raise InjectedAuditError(
            "forced document audit failure"
        )

    patch.setattr(
        documents_module,
        "log_event",
        failing_audit
    )

    return calls


@pytest.mark.parametrize(
    "kind,code,action",
    [
        ("topic", "ATOMICDOC-01", "TOPIC_CREATED"),
        ("document", "ATOMICDOC", "RECORD_CREATED"),
        ("catalog", "ATOMICDOC", "RECORD_CREATED"),
        ("image", "ATOMICDOC", "RECORD_CREATED"),
        ("aircraft", "ATOMICDOC", "RECORD_CREATED"),
        ("component", "ATOMICDOC", "RECORD_CREATED")
    ]
)
@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
def test_record_creation_atomicity(
    environment,
    monkeypatch,
    kind,
    code,
    action,
    failure_stage
):

    client = environment["client"]

    payload = {
        "code": code,
        "title": "Atomic New Record",
        "kind": kind
    }

    before = snapshot(environment)

    with monkeypatch.context() as patch:

        calls = inject_failure(
            patch,
            environment,
            before,
            action,
            failure_stage,
            record_delta=1
        )

        with pytest.raises(
            InjectedAuditError,
            match="forced document audit failure"
        ):

            client.post("/api/records", json=payload)

    assert calls == [action]

    assert snapshot(environment) == before

    assert get_record(
        environment,
        "Atomic New Record"
    ) is None

    assert_integrity(environment)

    response = client.post(
        "/api/records",
        json=payload
    )

    assert response.status_code == 200

    after = snapshot(environment)

    assert len(after["records"]) == (
        len(before["records"]) + 1
    )

    assert len(after["audit_logs"]) == (
        len(before["audit_logs"]) + 1
    )

    assert after["files"] == before["files"]
    assert after["users"] == before["users"]

    assert after["user_permissions"] == (
        before["user_permissions"]
    )

    assert_integrity(environment)


@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
def test_upload_atomicity_and_file_cleanup(
    environment,
    monkeypatch,
    failure_stage
):

    # Existing file must survive a failed new upload.

    response = upload_document(
        environment,
        "Existing Document"
    )

    assert response.status_code == 200

    before = snapshot(environment)

    with monkeypatch.context() as patch:

        calls = inject_failure(
            patch,
            environment,
            before,
            "FILE_UPLOADED",
            failure_stage,
            record_delta=1,
            file_delta=1
        )

        with pytest.raises(
            InjectedAuditError,
            match="forced document audit failure"
        ):

            upload_document(environment)

    assert calls == ["FILE_UPLOADED"]

    assert snapshot(environment) == before

    assert get_record(
        environment,
        "Atomic File"
    ) is None

    assert_integrity(environment)

    response = upload_document(environment)

    assert response.status_code == 200

    record = get_record(
        environment,
        "Atomic File"
    )

    assert record is not None

    stored = environment["files"] / record["stored"]

    assert stored.is_file()
    assert stored.read_bytes() == CONTENT

    after = snapshot(environment)

    assert len(after["records"]) == (
        len(before["records"]) + 1
    )

    assert len(after["files"]) == (
        len(before["files"]) + 1
    )

    assert len(after["audit_logs"]) == (
        len(before["audit_logs"]) + 1
    )

    for name, content in before["files"].items():

        assert after["files"][name] == content

    assert_integrity(environment)


@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
@pytest.mark.parametrize(
    "with_permission",
    [False, True],
    ids=["without-permission", "with-permission"]
)
def test_document_delete_atomicity(
    environment,
    monkeypatch,
    failure_stage,
    with_permission
):

    client = environment["client"]

    response = upload_document(environment)

    assert response.status_code == 200

    record = get_record(
        environment,
        "Atomic File"
    )

    record_id = record["id"]

    stored = environment["files"] / record["stored"]

    assert stored.read_bytes() == CONTENT

    if with_permission:

        response = client.post(
            "/api/permissions/grant",
            json={
                "username": "testlimited",
                "scope": "record",
                "target": str(record_id)
            }
        )

        assert response.status_code == 200

    before = snapshot(environment)

    endpoint = f"/api/records/{record_id}"

    with monkeypatch.context() as patch:

        calls = inject_failure(
            patch,
            environment,
            before,
            "RECORD_DELETED",
            failure_stage,
            record_delta=-1,
            permission_delta=-int(with_permission)
        )

        with pytest.raises(
            InjectedAuditError,
            match="forced document audit failure"
        ):

            client.delete(endpoint)

    assert calls == ["RECORD_DELETED"]

    assert snapshot(environment) == before

    assert get_record(
        environment,
        "Atomic File"
    ) == record

    assert stored.read_bytes() == CONTENT

    assert_integrity(environment)

    response = client.delete(endpoint)

    assert response.status_code == 200

    assert get_record(
        environment,
        "Atomic File"
    ) is None

    after = snapshot(environment)

    assert len(after["records"]) == (
        len(before["records"]) - 1
    )

    assert len(after["user_permissions"]) == (
        len(before["user_permissions"])
        - int(with_permission)
    )

    assert len(after["audit_logs"]) == (
        len(before["audit_logs"]) + 1
    )

    # Current production policy:
    # deleting a record does not delete its physical file.

    assert after["files"] == before["files"]

    assert_integrity(environment)


@pytest.mark.parametrize(
    "failure_stage",
    ["before-audit", "after-audit"]
)
def test_empty_topic_delete_atomicity(
    environment,
    monkeypatch,
    failure_stage
):

    client = environment["client"]

    root = get_record(
        environment,
        "Atomic Document Root"
    )

    before = snapshot(environment)

    endpoint = f"/api/records/{root['id']}"

    with monkeypatch.context() as patch:

        calls = inject_failure(
            patch,
            environment,
            before,
            "RECORD_DELETED",
            failure_stage,
            record_delta=-1
        )

        with pytest.raises(InjectedAuditError):

            client.delete(endpoint)

    assert calls == ["RECORD_DELETED"]

    assert snapshot(environment) == before

    assert_integrity(environment)

    response = client.delete(endpoint)

    assert response.status_code == 200

    assert get_record(
        environment,
        "Atomic Document Root"
    ) is None

    assert_integrity(environment)


def test_dependent_topic_delete_preserves_database(
    environment,
    monkeypatch
):

    client = environment["client"]

    response = upload_document(environment)

    assert response.status_code == 200

    root = get_record(
        environment,
        "Atomic Document Root"
    )

    before = snapshot(environment)

    def forbidden_audit(*args, **kwargs):

        pytest.fail(
            "Rejected deletion unexpectedly wrote audit"
        )

    monkeypatch.setattr(
        documents_module,
        "log_event",
        forbidden_audit
    )

    response = client.delete(
        f"/api/records/{root['id']}"
    )

    assert response.status_code == 409

    assert snapshot(environment) == before

    assert_integrity(environment)


def test_missing_parent_upload_cleans_new_file(
    environment,
    monkeypatch
):

    client = environment["client"]

    before = snapshot(environment)

    def forbidden_audit(*args, **kwargs):

        pytest.fail(
            "Invalid upload unexpectedly wrote audit"
        )

    monkeypatch.setattr(
        documents_module,
        "log_event",
        forbidden_audit
    )

    response = client.post(
        "/api/upload",
        data={
            "code": "MISSINGROOT-01",
            "title": "Invalid Upload",
            "kind": "document"
        },
        files={
            "file": (
                "invalid.txt",
                CONTENT,
                "text/plain"
            )
        }
    )

    assert response.status_code in (400, 404, 409)

    assert snapshot(environment) == before

    assert_integrity(environment)
