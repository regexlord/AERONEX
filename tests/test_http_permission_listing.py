"""Real HTTP, real sessions and real candidate SQLite tests."""

from datetime import datetime, timezone, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, APIRouter, Request
from fastapi.testclient import TestClient

from backend.database.provider import sqlite3
from backend.database.transactions import write_transaction
from backend.database.migration_v5 import install_v5_candidate_schema
from backend.permissions.department_repository import insert_department
from backend.permissions.department_association import assign_user_department
from backend.authentication.sessions import SessionManager
from backend.permissions import session_bound_permissions as sessions

from backend.permissions.http_permission_listing import list_http_permissions
from backend.permissions.http_permission_adapters import (
    grant_http_permission,
    revoke_http_permission,
)
from backend.documents.http_resource_adapters import search_http_records

from test_migration_v5_schema import v4


@pytest.fixture
def environment(monkeypatch, tmp_path):
    generator = v4.__wrapped__(SimpleNamespace(param=1))
    source = next(generator)

    c = None
    manager = None

    try:
        install_v5_candidate_schema(source)

        source.execute(
            "INSERT INTO users(name,role,digest) "
            "VALUES('viewer','02','synthetic')"
        )

        identities = dict(source.execute(
            "SELECT name,user_id FROM users"
        ).fetchall())

        department = insert_department(
            source,
            identities["admin"],
            "Engineering",
        )

        assign_user_department(
            source,
            identities["admin"],
            identities["limited"],
            department.department_id,
        )

        source.commit()

        path = tmp_path / "candidate.db"

        c = sqlite3.connect(
            str(path),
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
            sessions, "session_manager", manager
        )

        tokens = {
            name: manager.create(identity)
            for name, identity in identities.items()
        }

        app = FastAPI(
            docs_url=None,
            redoc_url=None,
            openapi_url=None,
        )

        router = APIRouter(prefix="/api")

        @router.get("/permissions/{username}")
        def listing(username: str, request: Request):
            return list_http_permissions(
                request,
                c,
                cookie_name="session",
                username=username,
            )

        @router.post("/permissions/grant")
        def grant(request: Request, payload: dict):
            return grant_http_permission(
                request,
                c,
                cookie_name="session",
                **payload,
            )

        @router.delete("/permissions/{permission_id}")
        def revoke(
            permission_id: int,
            request: Request,
            origin: str,
            reason: str,
        ):
            return revoke_http_permission(
                request,
                c,
                cookie_name="session",
                origin=origin,
                permission_id=permission_id,
                reason=reason,
            )

        @router.get("/records")
        def search(request: Request):
            return search_http_records(
                request,
                c,
                cookie_name="session",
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
            )

    finally:
        if manager is not None:
            manager.clear()

        if c is not None:
            c.close()

        generator.close()


def headers(e, name="admin"):
    return {
        "Cookie": "session=" + e.tokens[name]
    }


def grant(e, origin, effect="ALLOW", scope="record",
          target="2", actor="admin"):

    subject = (
        e.identities["limited"]
        if origin == "individual"
        else e.department_id
    )

    return e.client.post(
        "/api/permissions/grant",
        headers=headers(e, actor),
        json={
            "subject_id": subject,
            "scope": scope,
            "target": target,
            "effect": effect,
            "origin": origin,
            "reason": "Verified test requirement",
        },
    )


def listing(e, subject="limited", actor="admin"):
    return e.client.get(
        "/api/permissions/" + subject,
        headers=headers(e, actor),
    )


def revoke(e, origin, permission_id):
    return e.client.delete(
        "/api/permissions/" + str(permission_id),
        headers=headers(e),
        params={
            "origin": origin,
            "reason": "Test revocation",
        },
    )


def permission_rows(body, origin):
    return body[
        "individual_permissions"
        if origin == "individual"
        else "department_permissions"
    ]


@pytest.mark.parametrize("subject", [
    "admin", "viewer", "limited", "LIMITED",
])
def test_admin_listing(environment, subject):
    e = environment
    response = listing(e, subject)

    assert response.status_code == 200, response.text

    body = response.json()

    assert body["subject"]["username"] == subject.lower()
    assert body["effective_access_evaluated"] is False
    assert "digest" not in body["subject"]
    assert "salt" not in body["subject"]
    assert not e.c.in_transaction


@pytest.mark.parametrize("actor", ["viewer", "limited"])
@pytest.mark.parametrize("subject", ["admin", "limited", "missing"])
def test_non_admin_listing(environment, actor, subject):
    response = listing(environment, subject, actor)

    assert response.status_code == 403
    assert response.json() == {"detail": "Access denied"}


@pytest.mark.parametrize("mode", [
    "missing", "invalid", "revoked", "expired",
    "bearer", "mixed", "query",
])
def test_invalid_sessions(environment, mode):
    e = environment
    h = headers(e)
    path = "/api/permissions/limited"

    if mode == "missing":
        h = {}

    elif mode == "invalid":
        h = {"Cookie": "session=invalid-token"}

    elif mode == "revoked":
        e.manager.revoke(e.tokens["admin"])

    elif mode == "expired":
        e.clock[0] += 31

    elif mode == "bearer":
        h = {
            "Authorization": "Bearer " + e.tokens["admin"]
        }

    elif mode == "mixed":
        h["Authorization"] = "Bearer " + e.tokens["admin"]

    elif mode == "query":
        path += "?token=" + e.tokens["admin"]

    response = e.client.get(path, headers=h)

    assert response.status_code == 401
    assert response.json() == {
        "detail": "Authentication required"
    }


@pytest.mark.parametrize("origin", [
    "individual", "department",
])
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
@pytest.mark.parametrize("scope,target", [
    ("record", "2"),
    ("branch", "ROOT"),
])
def test_real_http_permission_history(
    environment, origin, effect, scope, target
):
    e = environment

    response = grant(
        e, origin, effect, scope, target
    )

    assert response.status_code == 200, response.text

    identity = response.json()["permission_id"]

    response = listing(e)

    assert response.status_code == 200, response.text

    rows = permission_rows(response.json(), origin)

    assert len(rows) == 1

    row = rows[0]

    assert row["permission_id"] == identity
    assert row["effect"] == effect
    assert row["scope"] == scope
    assert row["target"] == target
    assert row["origin"] == origin
    assert row["lifecycle_status"] == "ACTIVE"
    assert row["target_state"] == "ACTIVE"
    assert row["bound_record_id"] == (
        2 if scope == "record" else 1
    )

    result = revoke(e, origin, identity)

    assert result.status_code == 200, result.text

    response = listing(e)

    assert response.status_code == 200

    row = permission_rows(response.json(), origin)[0]

    assert row["permission_id"] == identity
    assert row["lifecycle_status"] == "REVOKED"
    assert row["revoked_by"] == e.identities["admin"]
    assert row["revoke_reason"] == "Test revocation"
    assert row["revoked_at"] is not None
    assert not e.c.in_transaction


@pytest.mark.parametrize("origin", [
    "individual", "department",
])
@pytest.mark.parametrize("actor", ["viewer", "limited"])
def test_non_admin_grant(environment, origin, actor):
    e = environment

    response = grant(e, origin, actor=actor)

    assert response.status_code == 403

    result = listing(e)

    assert result.status_code == 200
    assert permission_rows(result.json(), origin) == []


def test_unknown_subject(environment):
    response = listing(environment, "missing")

    assert response.status_code == 404
    assert response.json() == {
        "detail": "Permission subject not found"
    }


def test_origin_isolation(environment):
    e = environment

    first = grant(e, "individual")
    second = grant(e, "department")

    assert first.status_code == 200
    assert second.status_code == 200

    identity = first.json()["permission_id"]

    assert revoke(
        e, "individual", identity
    ).status_code == 200

    body = listing(e).json()

    assert body["individual_permissions"][0][
        "lifecycle_status"
    ] == "REVOKED"

    assert body["department_permissions"][0][
        "lifecycle_status"
    ] == "ACTIVE"


def test_disabled_subject_history(environment):
    e = environment

    assert grant(e, "individual").status_code == 200

    with write_transaction(e.c):
        e.c.execute(
            "UPDATE users SET digest='!disabled' "
            "WHERE user_id=?",
            (e.identities["limited"],),
        )

    response = listing(e)

    assert response.status_code == 200
    body = response.json()

    assert body["subject"]["is_active"] is False
    assert body["department"]["membership_eligible"] is False
    assert len(body["individual_permissions"]) == 1


def test_disabled_admin_session(environment):
    e = environment

    with write_transaction(e.c):
        e.c.execute(
            "UPDATE users SET digest='!disabled' "
            "WHERE user_id=?",
            (e.identities["admin"],),
        )

    assert listing(e).status_code == 401


def test_inactive_department_history(environment):
    e = environment

    assert grant(e, "department").status_code == 200

    from backend.permissions.department_repository import (
        change_department_status,
    )

    # Exercise the actual repository contract if supported
    # by the current pinned implementation.
    import inspect

    signature = inspect.signature(change_department_status)

    with write_transaction(e.c):
        signature.bind(
            e.c,
            e.identities["admin"],
            e.department_id,
            False,
        )

        change_department_status(
            e.c,
            e.identities["admin"],
            e.department_id,
            False,
        )

    body = listing(e).json()

    assert body["department"]["is_active"] is False
    assert body["department"]["membership_eligible"] is False
    assert len(body["department_permissions"]) == 1


def test_no_legacy_fallback(environment):
    e = environment

    count = e.c.execute(
        "SELECT COUNT(*) FROM user_permissions"
    ).fetchone()[0]

    assert count > 0

    body = listing(e).json()

    assert body["individual_permissions"] == []
    assert body["department_permissions"] == []


def test_corrupt_lifecycle_fails_closed(
    environment, monkeypatch
):
    e = environment

    assert grant(e, "individual").status_code == 200

    from backend.permissions import (
        http_permission_listing as module
    )

    def fail(*args, **kwargs):
        raise RuntimeError("PRIVATE_INTERNAL_ERROR")

    monkeypatch.setattr(
        module, "load_permission_metadata", fail
    )

    response = listing(e)

    assert response.status_code == 503
    assert response.json() == {
        "detail": "Operation unavailable"
    }

    assert "PRIVATE_INTERNAL_ERROR" not in response.text
    assert not e.c.in_transaction
