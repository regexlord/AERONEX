"""Real HTTP permission payload and database regression."""

import json

from datetime import (
    datetime,
    timedelta,
    timezone,
)

from types import SimpleNamespace

import pytest

from fastapi import (
    FastAPI,
    APIRouter,
    Request,
)

from fastapi.testclient import TestClient

from backend.database.provider import sqlite3

from backend.database.migration_v5 import (
    install_v5_candidate_schema,
)

from backend.authentication.sessions import (
    SessionManager,
)

from backend.permissions import (
    session_bound_permissions as sessions,
)

from backend.permissions.department_repository import (
    insert_department,
)

from backend.permissions.department_association import (
    assign_user_department,
)

from backend.permissions.http_permission_payload import (
    grant_permission_json,
    revoke_permission_json,
)

from backend.permissions.http_permission_listing import (
    list_http_permissions,
)

from backend.documents.http_resource_adapters import (
    search_http_records,
)

from backend.permissions.batch_authorization_v9 import (
    authorize_records_v9,
)

from backend.permissions.identity_renewal import (
    grant_permission_by_identity,
)

from backend.permissions.model import (
    PermissionRule,
    PermissionScope,
    PermissionEffect,
    PermissionOrigin,
)

from test_migration_v5_schema import v4


COOKIE = "session"

ORIGINS = [
    "individual",
    "department",
]

MICROSECOND = timedelta(microseconds=1)

CREATED = datetime(
    2035, 1, 1,
    tzinfo=timezone.utc,
)

EXPIRES = CREATED + timedelta(days=1)


@pytest.fixture
def environment(monkeypatch, tmp_path):

    generator = v4.__wrapped__(
        SimpleNamespace(param=1)
    )

    source = next(generator)

    c = None
    manager = None

    try:

        install_v5_candidate_schema(source)

        source.execute(
            "INSERT INTO users(name,role,digest) "
            "VALUES('viewer','02','synthetic')"
        )

        identities = dict(
            source.execute(
                "SELECT name,user_id FROM users"
            ).fetchall()
        )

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
            sessions,
            "session_manager",
            manager,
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

        @router.post("/permissions/grant")
        async def grant(request: Request):

            return await grant_permission_json(
                request,
                c,
                cookie_name=COOKIE,
            )

        @router.delete(
            "/permissions/{permission_id}"
        )
        async def revoke(
            request: Request,
            permission_id: int,
        ):

            return await revoke_permission_json(
                request,
                c,
                cookie_name=COOKIE,
                permission_id=permission_id,
            )

        @router.get("/permissions/{username}")
        def listing(
            request: Request,
            username: str,
        ):

            return list_http_permissions(
                request,
                c,
                cookie_name=COOKIE,
                username=username,
            )

        @router.get("/records")
        def search(request: Request):

            return search_http_records(
                request,
                c,
                cookie_name=COOKIE,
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


def headers(e, actor="admin"):

    return {
        "Cookie": COOKIE + "=" + e.tokens[actor],
    }


def subject_id(e, origin):

    if origin == "individual":
        return e.identities["limited"]

    return e.department_id


def payload(e, origin, effect="ALLOW"):

    return {
        "subject_id": subject_id(e, origin),
        "scope": "record",
        "target": "2",
        "effect": effect,
        "origin": origin,
        "reason": "Verified engineering requirement",
    }


def grant(e, origin, effect="ALLOW", actor="admin"):

    return e.client.post(
        "/api/permissions/grant",
        headers=headers(e, actor),
        json=payload(e, origin, effect),
    )


def revoke(e, origin, permission_id, actor="admin"):

    return e.client.request(
        "DELETE",
        "/api/permissions/" + str(permission_id),
        headers=headers(e, actor),
        json={
            "origin": origin,
            "reason": "Access withdrawn",
        },
    )


def table(origin):

    if origin == "individual":
        return "individual_permissions_v2"

    return "department_permissions"


def permission_id(e, origin):

    rows = e.c.execute(
        f"SELECT id FROM {table(origin)} "
        "ORDER BY id"
    ).fetchall()

    assert len(rows) == 1

    return rows[0][0]


def snapshot(e):

    assert not e.c.in_transaction

    tables = (
        "users",
        "records",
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
                    f"SELECT * FROM {name} ORDER BY rowid"
                ).fetchall()
            ),
        )
        for name in tables
    )


def search_ids(e, actor="limited"):

    response = e.client.get(
        "/api/records",
        headers=headers(e, actor),
    )

    assert response.status_code == 200

    return {
        item["record_id"]
        for item in response.json()["search"]["items"]
    }



@pytest.mark.parametrize("origin", ORIGINS)
def test_real_http_grant_revoke(environment, origin):

    e = environment

    assert 2 not in search_ids(e)

    response = grant(e, origin)

    assert response.status_code == 200

    pid = permission_id(e, origin)

    assert 2 in search_ids(e)

    response = revoke(e, origin, pid)

    assert response.status_code == 200

    assert 2 not in search_ids(e)

    assert e.c.execute(
        f"SELECT COUNT(*) FROM {table(origin)}"
    ).fetchone()[0] == 1


@pytest.mark.parametrize(
    "allow_origin,deny_origin",
    [
        ("individual", "individual"),
        ("individual", "department"),
        ("department", "individual"),
        ("department", "department"),
    ],
)
def test_real_http_deny_precedence(
    environment,
    allow_origin,
    deny_origin,
):

    e = environment

    assert grant(
        e, allow_origin, "ALLOW"
    ).status_code == 200

    assert 2 in search_ids(e)

    assert grant(
        e, deny_origin, "DENY"
    ).status_code == 200

    assert 2 not in search_ids(e)

    assert 2 in search_ids(e, "admin")
    assert 2 in search_ids(e, "viewer")


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "field,value",
    [
        ("actor_id", "untrusted"),
        ("granted_by", "untrusted"),
        ("reason", ""),
        ("effect", "allow"),
        ("target", "002"),
        ("target", 2),
        ("expires_at", "2035-01-01"),
        ("expires_at", "2035-01-01T00:00:00+03:00"),
        ("description", None),
    ],
)
def test_invalid_grant_database_nonmutation(
    environment,
    origin,
    field,
    value,
):

    e = environment

    before = snapshot(e)
    changes = e.c.total_changes

    body = payload(e, origin)
    body[field] = value

    response = e.client.post(
        "/api/permissions/grant",
        headers=headers(e),
        json=body,
    )

    assert response.status_code == 400
    assert snapshot(e) == before
    assert e.c.total_changes == changes


@pytest.mark.parametrize(
    "raw,status",
    [
        (b"{}", 400),
        (b"null", 400),
        (b'{"reason":"x","reason":"y"}', 400),
        (b'{"reason":NaN}', 400),
        (b'{"reason":"\xff"}', 400),
        (b" " * 16385, 413),
    ],
)
def test_invalid_raw_database_nonmutation(
    environment,
    raw,
    status,
):

    e = environment

    before = snapshot(e)
    changes = e.c.total_changes

    response = e.client.post(
        "/api/permissions/grant",
        headers={
            **headers(e),
            "Content-Type": "application/json",
        },
        content=raw,
    )

    assert response.status_code == status
    assert snapshot(e) == before
    assert e.c.total_changes == changes


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "field,value",
    [
        ("actor_id", "untrusted"),
        ("revoked_by", "untrusted"),
        ("reason", ""),
        ("origin", "unknown"),
        ("permission_id", 999),
    ],
)
def test_invalid_revoke_database_nonmutation(
    environment,
    origin,
    field,
    value,
):

    e = environment

    assert grant(e, origin).status_code == 200

    pid = permission_id(e, origin)

    before = snapshot(e)
    changes = e.c.total_changes

    body = {
        "origin": origin,
        "reason": "Valid reason",
    }

    body[field] = value

    response = e.client.request(
        "DELETE",
        f"/api/permissions/{pid}",
        headers=headers(e),
        json=body,
    )

    assert response.status_code == 400
    assert snapshot(e) == before
    assert e.c.total_changes == changes

    assert 2 in search_ids(e)


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "actor",
    ["viewer", "limited"],
)
def test_non_admin_grant_nonmutation(
    environment,
    origin,
    actor,
):

    e = environment

    before = snapshot(e)

    response = grant(
        e,
        origin,
        actor=actor,
    )

    assert response.status_code == 403
    assert snapshot(e) == before


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize(
    "actor",
    ["viewer", "limited"],
)
def test_non_admin_revoke_nonmutation(
    environment,
    origin,
    actor,
):

    e = environment

    assert grant(e, origin).status_code == 200

    pid = permission_id(e, origin)

    before = snapshot(e)

    response = revoke(
        e,
        origin,
        pid,
        actor,
    )

    assert response.status_code == 403
    assert snapshot(e) == before


@pytest.mark.parametrize("origin", ORIGINS)
def test_revoked_session_cannot_mutate(
    environment,
    origin,
):

    e = environment

    e.manager.revoke(
        e.tokens["admin"]
    )

    before = snapshot(e)

    response = grant(e, origin)

    assert response.status_code == 401
    assert snapshot(e) == before


@pytest.mark.parametrize("origin", ORIGINS)
def test_expired_session_cannot_mutate(
    environment,
    origin,
):

    e = environment

    e.clock[0] = 131.0

    before = snapshot(e)

    response = grant(e, origin)

    assert response.status_code == 401
    assert snapshot(e) == before


@pytest.mark.parametrize("origin", ORIGINS)
def test_http_expiration_persistence(
    environment,
    origin,
):

    e = environment

    expires = datetime.now(
        timezone.utc
    ) + timedelta(days=30)

    body = payload(e, origin)

    body["expires_at"] = (
        expires.isoformat(
            timespec="microseconds"
        )
    )

    response = e.client.post(
        "/api/permissions/grant",
        headers=headers(e),
        json=body,
    )

    assert response.status_code == 200

    stored = e.c.execute(
        f"SELECT expires_at FROM {table(origin)}"
    ).fetchone()[0]

    assert datetime.fromisoformat(stored) == expires

    assert 2 in search_ids(e)


@pytest.mark.parametrize("origin", ORIGINS)
def test_past_expiration_nonmutation(
    environment,
    origin,
):

    e = environment

    before = snapshot(e)

    body = payload(e, origin)

    body["expires_at"] = (
        datetime.now(timezone.utc)
        - timedelta(days=1)
    ).isoformat()

    response = e.client.post(
        "/api/permissions/grant",
        headers=headers(e),
        json=body,
    )

    assert 400 <= response.status_code < 600
    assert snapshot(e) == before
    assert 2 not in search_ids(e)


def direct_grant(
    e,
    origin,
    effect,
    *,
    expires_at=None,
):

    rule = PermissionRule(
        scope=PermissionScope.RECORD,
        target="2",
        effect=PermissionEffect(effect),
        origin=PermissionOrigin(origin),
    )

    return grant_permission_by_identity(
        e.c,
        e.identities["admin"],
        subject_id(e, origin),
        rule,
        reason="Exact UTC boundary fixture",
        expires_at=expires_at,
        now=CREATED,
    )


@pytest.mark.parametrize("origin", ORIGINS)
@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
@pytest.mark.parametrize(
    "now,active",
    [
        (CREATED - MICROSECOND, False),
        (CREATED, True),
        (CREATED + MICROSECOND, True),
        (EXPIRES - MICROSECOND, True),
        (EXPIRES, False),
        (EXPIRES + MICROSECOND, False),
    ],
)
def test_exact_database_authorization_boundary(
    environment,
    origin,
    effect,
    now,
    active,
):

    e = environment

    e.c.execute("BEGIN IMMEDIATE")

    if effect == "DENY":

        direct_grant(
            e,
            origin,
            "ALLOW",
        )

    direct_grant(
        e,
        origin,
        effect,
        expires_at=EXPIRES,
    )

    e.c.commit()

    e.c.execute("BEGIN")

    try:

        result = authorize_records_v9(
            e.c,
            e.identities["limited"],
            (2,),
            now=now,
        )

        if effect == "ALLOW":

            expected = active

        else:

            expected = (
                now >= CREATED
                and not active
            )

        assert result == (expected,)

    finally:

        e.c.rollback()


def test_database_integrity(environment):

    e = environment

    for origin in ORIGINS:

        assert grant(
            e, origin
        ).status_code == 200

        assert revoke(
            e,
            origin,
            permission_id(e, origin),
        ).status_code == 200

    assert e.c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert e.c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    assert not e.c.in_transaction
