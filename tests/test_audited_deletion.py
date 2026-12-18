import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from test_migration_v5_schema import v4

from backend.database.migration_v5 import (
    install_v5_candidate_schema,
)
from backend.database.atomic_migration_v5 import (
    prepare_atomic_v5_candidate,
)
from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)
from backend.documents import audited_deletion as deletion
from backend.documents.audited_creation import (
    create_audited_record,
)
from backend.permissions.record_identity import (
    record_identity_state,
)
from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)
from backend.permissions.identity_renewal import (
    grant_permission_by_identity,
)


@pytest.fixture(params=[False, True])
def candidate(request):

    fixture = v4.__wrapped__(
        SimpleNamespace(param=int(request.param))
    )

    c = next(fixture)

    try:
        prepare_atomic_v5_candidate(
            c,
            expected_source_schema_sha256=schema_fingerprint(c),
        )

        admin = c.execute(
            "SELECT user_id FROM users WHERE name='admin'"
        ).fetchone()[0]

        limited = c.execute(
            "SELECT user_id FROM users WHERE name='limited'"
        ).fetchone()[0]

        yield c, admin, limited

    finally:
        fixture.close()


def state(c):

    tables = (
        "records",
        "record_identity_registry",
        "individual_permissions_v2",
        "department_permissions",
        "individual_permission_revocations",
        "department_permission_revocations",
        "individual_permissions_v2_branch_bindings",
        "department_permissions_branch_bindings",
        "user_permissions",
        "audit_logs",
    )

    return {
        name: [
            tuple(row)
            for row in c.execute(
                "SELECT * FROM main." + name + " ORDER BY rowid"
            )
        ]
        for name in tables
    }


def test_delete_document(candidate):

    c, admin, _ = candidate

    result = deletion.delete_audited_record(c, admin, 2)

    assert result == {
        "record_id": 2,
        "deleted": True,
        "physical_file_deleted": False,
    }

    assert record_identity_state(c, 2) == "RETIRED"
    assert record_identity_state(c, 1) == "ACTIVE"

    assert c.execute(
        "SELECT 1 FROM records WHERE id=2"
    ).fetchone() is None


def test_deletion_audit(candidate):

    c, admin, _ = candidate

    deletion.delete_audited_record(c, admin, 2)

    event = c.execute(
        "SELECT user_id,action,target_id,old_value,new_value "
        "FROM audit_logs WHERE action='RECORD_DELETED'"
    ).fetchone()

    assert tuple(event[:3]) == (
        admin, "RECORD_DELETED", "2"
    )

    assert json.loads(event[3])["title"] == "Document"
    assert event[4] is None


def test_dependent_topic_rejected(candidate):

    c, admin, _ = candidate
    before = state(c)

    with pytest.raises(HTTPException) as error:
        deletion.delete_audited_record(c, admin, 1)

    assert error.value.status_code == 409
    assert state(c) == before


def test_empty_topic_deletion(candidate):

    c, admin, _ = candidate

    deletion.delete_audited_record(c, admin, 2)
    deletion.delete_audited_record(c, admin, 1)

    assert record_identity_state(c, 1) == "RETIRED"
    assert record_identity_state(c, 2) == "RETIRED"


@pytest.mark.parametrize(
    "record_id",
    [0, -1, True, False, "2", None, 2.0, 2**63, 999],
)
def test_invalid_or_missing_id(candidate, record_id):

    c, admin, _ = candidate
    before = state(c)

    with pytest.raises(HTTPException) as error:
        deletion.delete_audited_record(
            c, admin, record_id
        )

    assert error.value.status_code == 404
    assert state(c) == before


def test_limited_deletion_rejected(candidate):

    c, _, limited = candidate
    before = state(c)

    from backend.permissions.department_repository import (
        DepartmentAuthorizationError,
    )

    with pytest.raises(DepartmentAuthorizationError):
        deletion.delete_audited_record(c, limited, 2)

    assert state(c) == before


def test_disabled_admin_rejected(candidate):

    c, admin, _ = candidate

    c.execute(
        "UPDATE users SET digest='!disabled' WHERE user_id=?",
        (admin,),
    )

    before = state(c)

    from backend.permissions.department_repository import (
        DepartmentAuthorizationError,
    )

    with pytest.raises(DepartmentAuthorizationError):
        deletion.delete_audited_record(c, admin, 2)

    assert state(c) == before


def test_permission_history_preserved(candidate):

    c, admin, _ = candidate

    before = state(c)

    deletion.delete_audited_record(c, admin, 2)

    after = state(c)

    for table in (
        "individual_permissions_v2",
        "department_permissions",
        "individual_permission_revocations",
        "department_permission_revocations",
        "user_permissions",
        "record_identity_registry",
    ):
        assert after[table] == before[table]


@pytest.mark.parametrize("effect", [
    PermissionEffect.ALLOW,
    PermissionEffect.DENY,
])
def test_branch_history_preserved(candidate, effect):

    c, admin, limited = candidate

    grant_permission_by_identity(
        c,
        admin,
        limited,
        PermissionRule(
            PermissionScope.BRANCH,
            "ROOT",
            effect,
            PermissionOrigin.INDIVIDUAL,
        ),
        reason="Deletion history test",
    )

    before = state(c)

    deletion.delete_audited_record(c, admin, 2)
    deletion.delete_audited_record(c, admin, 1)

    after = state(c)

    assert after["individual_permissions_v2"] == (
        before["individual_permissions_v2"]
    )

    assert after["individual_permissions_v2_branch_bindings"] == (
        before["individual_permissions_v2_branch_bindings"]
    )


def test_retired_id_not_reused(candidate):

    c, admin, _ = candidate

    deletion.delete_audited_record(c, admin, 2)

    new_id = create_audited_record(
        c,
        admin,
        code="ROOT",
        title="Replacement",
        kind="document",
    )

    assert new_id > 2
    assert record_identity_state(c, 2) == "RETIRED"


def test_repeated_deletion_rejected(candidate):

    c, admin, _ = candidate

    deletion.delete_audited_record(c, admin, 2)

    before = state(c)

    with pytest.raises(HTTPException) as error:
        deletion.delete_audited_record(c, admin, 2)

    assert error.value.status_code == 404
    assert state(c) == before


def test_audit_failure_rolls_back(candidate, monkeypatch):

    c, admin, _ = candidate
    before = state(c)

    def fail(*args, **kwargs):
        raise RuntimeError("Injected audit failure")

    monkeypatch.setattr(deletion, "log_event", fail)

    with pytest.raises(RuntimeError, match="Injected"):
        deletion.delete_audited_record(c, admin, 2)

    assert state(c) == before
    assert record_identity_state(c, 2) == "ACTIVE"


def test_missing_audit_rolls_back(candidate, monkeypatch):

    c, admin, _ = candidate
    before = state(c)

    monkeypatch.setattr(
        deletion,
        "log_event",
        lambda *a, **k: "missing-event",
    )

    with pytest.raises(deletion.AuditedDeletionError):
        deletion.delete_audited_record(c, admin, 2)

    assert state(c) == before


def test_outer_transaction_rollback(candidate):

    c, admin, _ = candidate

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    before = state(c)

    deletion.delete_audited_record(c, admin, 2)
    c.rollback()

    assert state(c) == before


def test_physical_file_preserved(candidate, tmp_path):

    c, admin, _ = candidate

    stored = "a" * 32 + ".pdf"
    physical = tmp_path / stored

    content = b"%PDF-1.7\nDeletion retention test"
    physical.write_bytes(content)

    record_id = create_audited_record(
        c,
        admin,
        code="ROOT",
        title="Uploaded record",
        kind="document",
        filename="test.pdf",
        stored=stored,
    )

    result = deletion.delete_audited_record(
        c, admin, record_id
    )

    assert result["physical_file_deleted"] is False
    assert physical.read_bytes() == content


def test_database_integrity(candidate):

    c, admin, _ = candidate

    deletion.delete_audited_record(c, admin, 2)

    assert c.execute(
        "PRAGMA main.integrity_check"
    ).fetchone()[0] == "ok"

    assert c.execute(
        "PRAGMA main.foreign_key_check"
    ).fetchall() == []


def test_http_adapter_delegation(candidate, monkeypatch):

    c, admin, _ = candidate

    request = object()
    captured = {}

    def dispatch(req, connection, **kwargs):

        assert req is request
        assert connection is c

        captured.update(kwargs)

        actor = {
            "user_id": admin,
            "name": "admin",
            "role": "01",
        }

        assert kwargs["resource_check"](
            connection, actor
        ) is True

        return kwargs["operation"](
            connection, actor
        )

    monkeypatch.setattr(
        deletion,
        "execute_http_policy",
        dispatch,
    )

    result = deletion.delete_http_record(
        request,
        c,
        cookie_name="aeronex_session",
        record_id=2,
    )

    assert result["deleted"] is True

    assert captured["route_template"] == (
        "/api/records/{id}"
    )

    assert captured["resource_guard"] is (
        deletion.ResourceGuard.RECORD_WRITE
    )
