
"""Real candidate HTTP file and deletion security regression."""

import json
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from fastapi import FastAPI, APIRouter, Request
from fastapi.testclient import TestClient

from backend.database.provider import sqlite3
from backend.database.unified_migration_v5 import (
    migrate_unified_v5,
    schema_state,
)
from backend.authentication.sessions import SessionManager
from backend.permissions import session_bound_permissions as sessions
from backend.documents import audited_deletion as deletion
from backend.documents.audited_creation import (
    create_audited_record,
)
from backend.documents.policy_secure_file_http import (
    create_policy_secure_file_router,
)
from backend.permissions.department_repository import (
    insert_department,
)
from backend.permissions.department_association import (
    assign_user_department,
)
from backend.permissions.identity_renewal import (
    grant_permission_by_identity,
)
from backend.permissions.permission_lifecycle import (
    revoke_permission,
)
from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)
from backend.permissions.record_identity import (
    record_identity_state,
)
from backend.database.transactions import (
    read_transaction,
)
from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)
from test_migration_v5_schema import v4


COOKIE = "aeronex_test_session"

CONTENT = (
    b"%PDF-1.7\n"
    + b"AERONEX synthetic file fixture\n" * 5000
    + b"\n%%EOF\n"
)

STORED = "a" * 32 + ".pdf"
FILENAME = "engineering-manual.pdf"


@pytest.fixture
def environment(tmp_path, monkeypatch):

    generator = v4.__wrapped__(
        SimpleNamespace(param=1)
    )

    source = next(generator)
    c = None
    manager = None

    try:

        if not source.in_transaction:
            source.execute("BEGIN IMMEDIATE")

        migrate_unified_v5(source)

        assert schema_state(source) == "UNIFIED_V5"

        source.execute(
            "INSERT INTO users(name,role,digest) "
            "VALUES('viewer','02','synthetic')"
        )

        identities = dict(
            source.execute(
                "SELECT name,user_id FROM users"
            ).fetchall()
        )

        admin = identities["admin"]

        department = insert_department(
            source,
            admin,
            "Engineering",
        )

        assign_user_department(
            source,
            admin,
            identities["limited"],
            department.department_id,
        )

        root_id = create_audited_record(
            source,
            admin,
            code="HTTPFILE",
            title="HTTP file test root",
            kind="topic",
        )

        record_id = create_audited_record(
            source,
            admin,
            code="HTTPFILE",
            title="Protected engineering manual",
            kind="document",
            filename=FILENAME,
            stored=STORED,
        )

        empty_topic = create_audited_record(
            source,
            admin,
            code="EMPTYHTTP",
            title="Empty topic",
            kind="topic",
        )

        source.commit()

        db_path = tmp_path / "candidate.db"
        storage = tmp_path / "storage"
        storage.mkdir()

        physical = storage / STORED
        physical.write_bytes(CONTENT)

        c = sqlite3.connect(
            str(db_path),
            check_same_thread=False,
        )

        source.backup(c)

        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA recursive_triggers=ON")

        clock = [100.0]

        manager = SessionManager(
            idle_timeout=10,
            absolute_timeout=30,
            clock=lambda: clock[0],
        )

        monkeypatch.setattr(
            sessions,
            "session_manager",
            manager,
        )

        tokens = {
            name: manager.create(identity)
            for name, identity in identities.items()
        }

        connections = {
            "opened": 0,
            "closed": 0,
        }

        @contextmanager
        def connection_context():

            connection = sqlite3.connect(
                str(db_path)
            )

            connections["opened"] += 1

            try:

                connection.execute(
                    "PRAGMA foreign_keys=ON"
                )

                connection.execute(
                    "PRAGMA recursive_triggers=ON"
                )

                yield connection

            finally:

                connection.close()
                connections["closed"] += 1

        app = FastAPI(
            docs_url=None,
            redoc_url=None,
            openapi_url=None,
        )

        app.include_router(
            create_policy_secure_file_router(
                connection_context,
                storage,
                cookie_name=COOKIE,
            )
        )

        router = APIRouter(prefix="/api")

        @router.delete("/records/{id}")
        def delete_record(
            request: Request,
            id: int,
        ):

            with connection_context() as connection:

                return deletion.delete_http_record(
                    request,
                    connection,
                    cookie_name=COOKIE,
                    record_id=id,
                )

        app.include_router(router)

        with TestClient(app) as client:

            yield SimpleNamespace(
                c=c,
                client=client,
                manager=manager,
                clock=clock,
                tokens=tokens,
                identities=identities,
                department_id=department.department_id,
                record_id=record_id,
                root_id=root_id,
                empty_topic=empty_topic,
                physical=physical,
                storage=storage,
                connections=connections,
            )

    finally:

        if manager is not None:
            manager.clear()

        if c is not None:
            c.close()

        generator.close()


def file_path(e, mode, record_id=None):

    if record_id is None:
        record_id = e.record_id

    return (
        f"/api/secure-files/{record_id}/{mode}"
    )


def bearer(e, actor):

    return {
        "Authorization":
            "Bearer " + e.tokens[actor]
    }


def cookie(e, actor):

    return {
        "Cookie":
            COOKIE + "=" + e.tokens[actor]
    }


def get_file(
    e,
    actor="admin",
    mode="download",
    record_id=None,
):

    return e.client.get(
        file_path(e, mode, record_id),
        headers=bearer(e, actor),
    )


def delete_record(
    e,
    actor="admin",
    record_id=None,
):

    if record_id is None:
        record_id = e.record_id

    return e.client.delete(
        f"/api/records/{record_id}",
        headers=cookie(e, actor),
    )


def snapshot(e):

    assert not e.c.in_transaction

    tables = (
        "users",
        "records",
        "record_identity_registry",
        "departments",
        "individual_permissions_v2",
        "department_permissions",
        "individual_permission_revocations",
        "department_permission_revocations",
        "individual_permissions_v2_branch_bindings",
        "department_permissions_branch_bindings",
        "user_permissions",
        "audit_logs",
    )

    return tuple(
        (
            name,
            tuple(
                tuple(row)
                for row in e.c.execute(
                    "SELECT * FROM main."
                    + name
                    + " ORDER BY rowid"
                ).fetchall()
            ),
        )
        for name in tables
    )


def permission_history(e):

    return tuple(
        (name, rows)
        for name, rows in snapshot(e)
        if name in (
            "individual_permissions_v2",
            "department_permissions",
            "individual_permission_revocations",
            "department_permission_revocations",
            "individual_permissions_v2_branch_bindings",
            "department_permissions_branch_bindings",
            "user_permissions",
        )
    )


def grant(e, origin, effect="ALLOW"):

    subject = (
        e.identities["limited"]
        if origin == "individual"
        else e.department_id
    )

    rule = PermissionRule(
        scope=PermissionScope.RECORD,
        target=str(e.record_id),
        effect=PermissionEffect(effect),
        origin=PermissionOrigin(origin),
    )

    e.c.execute("BEGIN IMMEDIATE")

    try:

        result = grant_permission_by_identity(
            e.c,
            e.identities["admin"],
            subject,
            rule,
            reason="HTTP security regression",
        )

        e.c.commit()

    except BaseException:

        e.c.rollback()
        raise

    return (
        result.permission_id
        if origin == "individual"
        else result
    )


def revoke(e, origin, permission_id):

    e.c.execute("BEGIN IMMEDIATE")

    try:

        revoke_permission(
            e.c,
            e.identities["admin"],
            PermissionOrigin(origin),
            permission_id,
            reason="HTTP access withdrawn",
        )

        e.c.commit()

    except BaseException:

        e.c.rollback()
        raise


def assert_file_success(response, mode):

    assert response.status_code == 200
    assert response.content == CONTENT

    assert response.headers["content-type"] == (
        "application/pdf"
    )

    assert int(
        response.headers["content-length"]
    ) == len(CONTENT)

    assert "no-store" in (
        response.headers["cache-control"]
    )

    assert response.headers[
        "x-content-type-options"
    ] == "nosniff"

    assert response.headers[
        "referrer-policy"
    ] == "no-referrer"

    assert response.headers[
        "accept-ranges"
    ] == "none"

    disposition = response.headers[
        "content-disposition"
    ]

    expected = (
        "inline"
        if mode == "preview"
        else "attachment"
    )

    assert disposition.startswith(expected)
    assert FILENAME in disposition


def assert_file_error(response, status):

    assert response.status_code == status

    assert CONTENT not in response.content
    assert FILENAME not in response.text
    assert STORED not in response.text

    assert "content-disposition" not in (
        response.headers
    )

    assert "no-store" in (
        response.headers["cache-control"]
    )

    assert response.headers[
        "x-content-type-options"
    ] == "nosniff"


@pytest.mark.parametrize(
    "mode", ["preview", "download"]
)
@pytest.mark.parametrize(
    "actor", ["admin", "viewer"]
)
def test_full_access(environment, mode, actor):

    e = environment
    before = snapshot(e)

    assert_file_success(
        get_file(e, actor, mode),
        mode,
    )

    assert snapshot(e) == before

    assert e.connections["opened"] == 1
    assert e.connections["closed"] == 1


@pytest.mark.parametrize(
    "mode", ["preview", "download"]
)
def test_default_deny(environment, mode):

    e = environment
    before = snapshot(e)

    assert_file_error(
        get_file(e, "limited", mode),
        404,
    )

    assert snapshot(e) == before


@pytest.mark.parametrize(
    "mode", ["preview", "download"]
)
@pytest.mark.parametrize(
    "origin", ["individual", "department"]
)
def test_grant_revocation(environment, mode, origin):

    e = environment

    permission_id = grant(e, origin)

    assert_file_success(
        get_file(e, "limited", mode),
        mode,
    )

    revoke(e, origin, permission_id)

    assert_file_error(
        get_file(e, "limited", mode),
        404,
    )

    assert e.physical.read_bytes() == CONTENT


@pytest.mark.parametrize(
    "mode", ["preview", "download"]
)
@pytest.mark.parametrize(
    "allow_origin", ["individual", "department"]
)
@pytest.mark.parametrize(
    "deny_origin", ["individual", "department"]
)
def test_deny_precedence(
    environment,
    mode,
    allow_origin,
    deny_origin,
):

    e = environment

    grant(e, allow_origin, "ALLOW")
    grant(e, deny_origin, "DENY")

    assert_file_error(
        get_file(e, "limited", mode),
        404,
    )


@pytest.mark.parametrize(
    "mode", ["preview", "download"]
)
@pytest.mark.parametrize(
    "actor", ["admin", "viewer", "limited"]
)
def test_revoked_session(
    environment,
    mode,
    actor,
):

    e = environment

    if actor == "limited":
        grant(e, "individual")

    e.manager.revoke(e.tokens[actor])

    assert_file_error(
        get_file(e, actor, mode),
        401,
    )


@pytest.mark.parametrize(
    "mode", ["preview", "download"]
)
@pytest.mark.parametrize(
    "actor", ["admin", "viewer", "limited"]
)
def test_expired_session(
    environment,
    mode,
    actor,
):

    e = environment

    if actor == "limited":
        grant(e, "department")

    e.clock[0] = 131.0

    assert_file_error(
        get_file(e, actor, mode),
        401,
    )


@pytest.mark.parametrize(
    "mode", ["preview", "download"]
)
@pytest.mark.parametrize(
    "credential_case",
    [
        "missing",
        "cookie_only",
        "invalid_bearer",
        "ambiguous",
        "query_token",
    ],
)
def test_credential_isolation(
    environment,
    mode,
    credential_case,
):

    e = environment
    url = file_path(e, mode)

    headers = {}

    if credential_case == "cookie_only":
        headers = cookie(e, "admin")

    elif credential_case == "invalid_bearer":
        headers = {
            "Authorization": "Basic invalid"
        }

    elif credential_case == "ambiguous":
        headers = {
            **bearer(e, "admin"),
            **cookie(e, "admin"),
        }

    elif credential_case == "query_token":
        headers = bearer(e, "admin")
        url += "?token=" + e.tokens["admin"]

    before = snapshot(e)

    response = e.client.get(
        url,
        headers=headers,
    )

    assert response.status_code in (400, 401, 403)
    assert CONTENT not in response.content
    assert "content-disposition" not in (
        response.headers
    )

    assert snapshot(e) == before
    assert e.connections["opened"] == 0


@pytest.mark.parametrize(
    "mode", ["preview", "download"]
)
def test_missing_physical_file(environment, mode):

    e = environment
    e.physical.unlink()

    before = snapshot(e)

    assert_file_error(
        get_file(e, "admin", mode),
        404,
    )

    assert snapshot(e) == before


def test_invalid_preview_signature(environment):

    e = environment

    e.physical.write_bytes(
        b"Not a PDF document"
    )

    assert_file_error(
        get_file(e, "admin", "preview"),
        404,
    )


@pytest.mark.parametrize(
    "mode", ["preview", "download"]
)
def test_topic_is_not_file(environment, mode):

    e = environment

    assert_file_error(
        get_file(
            e,
            "admin",
            mode,
            e.root_id,
        ),
        404,
    )


@pytest.mark.parametrize(
    "mode", ["preview", "download"]
)
def test_missing_record(environment, mode):

    e = environment

    assert_file_error(
        get_file(
            e,
            "admin",
            mode,
            999999999,
        ),
        404,
    )


@pytest.mark.parametrize(
    "actor", ["viewer", "limited"]
)
def test_non_admin_deletion(environment, actor):

    e = environment

    if actor == "limited":
        grant(e, "individual")

    before = snapshot(e)

    response = delete_record(e, actor)

    assert response.status_code == 403
    assert snapshot(e) == before
    assert e.physical.read_bytes() == CONTENT


def test_missing_deletion_credentials(environment):

    e = environment
    before = snapshot(e)

    response = e.client.delete(
        f"/api/records/{e.record_id}"
    )

    assert response.status_code == 401
    assert snapshot(e) == before


@pytest.mark.parametrize(
    "session_case", ["revoked", "expired"]
)
def test_invalid_session_deletion(
    environment,
    session_case,
):

    e = environment
    before = snapshot(e)

    if session_case == "revoked":
        e.manager.revoke(e.tokens["admin"])
    else:
        e.clock[0] = 131.0

    response = delete_record(e)

    assert response.status_code == 401
    assert snapshot(e) == before


def test_dependent_topic_protection(environment):

    e = environment
    before = snapshot(e)

    response = delete_record(
        e,
        record_id=e.root_id,
    )

    assert response.status_code == 409
    assert snapshot(e) == before


def test_empty_topic_deletion(environment):

    e = environment

    response = delete_record(
        e,
        record_id=e.empty_topic,
    )

    assert response.status_code == 200

    assert response.json()["deleted"] is True

    with read_transaction(e.c):

        assert record_identity_state(
            e.c,
            e.empty_topic,
        ) == "RETIRED"

    assert not e.c.in_transaction


def test_deletion_audit_and_retention(environment):

    e = environment

    grant(e, "individual")
    grant(e, "department")

    history = permission_history(e)

    audit_before = e.c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0]

    response = delete_record(e)

    assert response.status_code == 200

    assert response.json() == {
        "record_id": e.record_id,
        "deleted": True,
        "physical_file_deleted": False,
    }

    with read_transaction(e.c):

        assert record_identity_state(
            e.c,
            e.record_id,
        ) == "RETIRED"

    assert not e.c.in_transaction

    assert e.c.execute(
        "SELECT id FROM records WHERE id=?",
        (e.record_id,),
    ).fetchone() is None

    assert permission_history(e) == history
    assert e.physical.read_bytes() == CONTENT

    audit_after = e.c.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0]

    assert audit_after == audit_before + 1

    event = e.c.execute(
        "SELECT user_id,role,action,target_id,"
        "result,old_value,new_value "
        "FROM audit_logs "
        "WHERE action='RECORD_DELETED' "
        "AND target_id=?",
        (str(e.record_id),),
    ).fetchone()

    assert event is not None

    assert tuple(event[:5]) == (
        e.identities["admin"],
        "01",
        "RECORD_DELETED",
        str(e.record_id),
        "success",
    )

    old_value = json.loads(event[5])

    assert old_value["code"] == "HTTPFILE"
    assert old_value["kind"] == "document"
    assert event[6] is None


@pytest.mark.parametrize(
    "mode", ["preview", "download"]
)
@pytest.mark.parametrize(
    "actor", ["admin", "viewer", "limited"]
)
def test_deleted_file_unavailable(
    environment,
    mode,
    actor,
):

    e = environment

    grant(e, "individual")

    assert_file_success(
        get_file(e, actor, mode),
        mode,
    )

    assert delete_record(e).status_code == 200

    assert_file_error(
        get_file(e, actor, mode),
        404,
    )

    assert e.physical.read_bytes() == CONTENT


def test_repeated_deletion(environment):

    e = environment

    assert delete_record(e).status_code == 200

    before = snapshot(e)

    assert delete_record(e).status_code == 404

    assert snapshot(e) == before


def test_retired_identity_not_reused(environment):

    e = environment

    grant(e, "individual")

    assert delete_record(e).status_code == 200

    e.c.execute("BEGIN IMMEDIATE")

    try:

        new_id = create_audited_record(
            e.c,
            e.identities["admin"],
            code="HTTPFILE",
            title="Replacement document",
            kind="document",
        )

        assert new_id > e.record_id

        assert authorize_records_v9(
            e.c,
            e.identities["limited"],
            (e.record_id, new_id),
        ) == (False, False)

        e.c.commit()

    except BaseException:

        e.c.rollback()
        raise


def test_deletion_audit_failure_rollback(
    environment,
    monkeypatch,
):

    e = environment
    grant(e, "individual")

    before = snapshot(e)

    def fail_audit(*args, **kwargs):

        raise RuntimeError(
            "SYNTHETIC_PRIVATE_AUDIT_FAILURE"
        )

    monkeypatch.setattr(
        deletion,
        "log_event",
        fail_audit,
    )

    response = delete_record(e)

    assert response.status_code == 503

    assert (
        "SYNTHETIC_PRIVATE_AUDIT_FAILURE"
        not in response.text
    )

    assert snapshot(e) == before

    assert_file_success(
        get_file(e, "limited"),
        "download",
    )


def test_database_integrity(environment):

    e = environment

    grant(e, "individual")
    grant(e, "department")

    assert delete_record(e).status_code == 200

    assert e.c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert e.c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    assert not e.c.in_transaction

    assert e.connections["opened"] == (
        e.connections["closed"]
    )
