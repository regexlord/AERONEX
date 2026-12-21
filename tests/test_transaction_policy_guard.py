import uuid

import pytest
from fastapi import HTTPException

from backend.database.provider import sqlite3
from backend.authentication.sessions import SessionManager

from backend.permissions import (
    session_bound_permissions as sessions,
)

from backend.permissions.api_policy import (
    API_POLICIES,
    AccessLevel,
    CredentialMode,
    Operation,
    ResourceGuard,
)

from backend.permissions.transaction_policy_guard import (
    execute_transaction_policy,
    resolve_transaction_policy,
)


PROTECTED = tuple(
    key for key, policy in API_POLICIES.items()
    if policy.access not in (
        AccessLevel.PUBLIC,
        AccessLevel.SESSION_TERMINATION,
    )
)

SPECIAL = tuple(
    key for key in API_POLICIES
    if key not in PROTECTED
)

RESOURCE_ROUTES = tuple(
    key for key in PROTECTED
    if API_POLICIES[key].resource_guard
    is not ResourceGuard.NONE
)


@pytest.fixture
def environment(monkeypatch):
    c = sqlite3.connect(":memory:")
    c.execute("PRAGMA foreign_keys=ON")

    c.execute("""
        CREATE TABLE users (
            user_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            role TEXT NOT NULL,
            digest TEXT NOT NULL
        )
    """)

    c.execute("""
        CREATE TABLE effects (
            value TEXT NOT NULL
        )
    """)

    identities = {}

    for role in ("01", "02", "03"):
        identity = str(uuid.uuid4())
        identities[role] = identity

        c.execute(
            "INSERT INTO users VALUES (?,?,?,?)",
            (identity, "user_" + role, role, "test-digest"),
        )

    c.commit()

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
        role: manager.create(identity)
        for role, identity in identities.items()
    }

    try:
        yield c, manager, identities, tokens, clock
    finally:
        manager.clear()
        c.close()


def invoke(c, token, key, operation, **overrides):
    policy = API_POLICIES[key]

    kwargs = {
        "method": key[0],
        "route_template": key[1],
        "credential_mode": policy.credentials,
        "operation": operation,
        "resource_guard": policy.resource_guard,
        "resource_check": (
            None
            if policy.resource_guard is ResourceGuard.NONE
            else lambda connection, actor: True
        ),
    }

    kwargs.update(overrides)

    return execute_transaction_policy(
        c, token, **kwargs
    )


def read_role(c, actor):
    assert c.in_transaction
    return actor["role"]


def write_effect(c, actor):
    assert c.in_transaction

    c.execute(
        "INSERT INTO effects VALUES (?)",
        (actor["user_id"],),
    )

    return actor["role"]


def assert_status(status, function):
    with pytest.raises(HTTPException) as caught:
        function()

    assert caught.value.status_code == status


@pytest.mark.parametrize("key", PROTECTED)
@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_transaction_role_matrix(environment, key, role):
    c, manager, ids, tokens, clock = environment
    policy = API_POLICIES[key]
    called = []

    def operation(connection, actor):
        called.append(True)

        assert connection is c
        assert connection.in_transaction

        query_only = c.execute(
            "PRAGMA query_only"
        ).fetchone()[0]

        assert query_only == (
            1 if policy.operation is Operation.READ else 0
        )

        return actor["user_id"]

    if (
        policy.access is AccessLevel.ADMIN
        and role != "01"
    ):
        assert_status(
            403,
            lambda: invoke(
                c, tokens[role], key, operation
            ),
        )
        assert called == []
    else:
        assert invoke(
            c, tokens[role], key, operation
        ) == ids[role]

        assert called == [True]

    assert not c.in_transaction
    assert c.execute(
        "PRAGMA query_only"
    ).fetchone()[0] == 0


@pytest.mark.parametrize("key", SPECIAL)
def test_special_endpoint_requires_adapter(key):
    policy = API_POLICIES[key]

    assert_status(
        403,
        lambda: resolve_transaction_policy(
            *key, policy.credentials
        ),
    )


@pytest.mark.parametrize("key", PROTECTED)
def test_wrong_credentials(key):
    policy = API_POLICIES[key]

    wrong = (
        CredentialMode.BEARER
        if policy.credentials is CredentialMode.COOKIE
        else CredentialMode.COOKIE
    )

    assert_status(
        401,
        lambda: resolve_transaction_policy(*key, wrong),
    )


@pytest.mark.parametrize("key", [
    ("GET", "/unknown"),
    ("GET", "/api/file/1"),
    ("get", "/api/me"),
    ("HEAD", "/api/me"),
    ("POST", "/api/me"),
    ("GET", "/api/me?role=01"),
    ("GET", "/api/me/"),
    (None, "/api/me"),
])
def test_unknown_policy(key):
    assert_status(
        403,
        lambda: resolve_transaction_policy(
            *key, CredentialMode.COOKIE
        ),
    )


@pytest.mark.parametrize("key", RESOURCE_ROUTES)
def test_missing_resource_check(environment, key):
    c, manager, ids, tokens, clock = environment

    assert_status(
        403,
        lambda: invoke(
            c, tokens["01"], key, read_role,
            resource_check=None,
        ),
    )


@pytest.mark.parametrize("key", RESOURCE_ROUTES)
@pytest.mark.parametrize("decision", [
    False, None, 0, 1, "ALLOW", [], {},
])
def test_resource_denial(environment, key, decision):
    c, manager, ids, tokens, clock = environment
    called = []

    def operation(connection, actor):
        called.append(True)

    assert_status(
        403,
        lambda: invoke(
            c, tokens["01"], key, operation,
            resource_check=lambda c, a: decision,
        ),
    )

    assert called == []
    assert not c.in_transaction


@pytest.mark.parametrize("key", RESOURCE_ROUTES)
def test_wrong_resource_guard(environment, key):
    c, manager, ids, tokens, clock = environment

    assert_status(
        403,
        lambda: invoke(
            c, tokens["01"], key, read_role,
            resource_guard=ResourceGuard.NONE,
        ),
    )


@pytest.mark.parametrize("token", [
    None, "", True, 123, [], {}, "invalid",
])
def test_invalid_session(environment, token):
    c, manager, ids, tokens, clock = environment

    assert_status(
        401,
        lambda: invoke(
            c, token, ("GET", "/api/me"), read_role
        ),
    )


@pytest.mark.parametrize("role", ["01", "02", "03"])
@pytest.mark.parametrize("state", [
    "revoked", "expired", "disabled", "deleted",
])
def test_inactive_actor(environment, role, state):
    c, manager, ids, tokens, clock = environment

    if state == "revoked":
        manager.revoke(tokens[role])

    elif state == "expired":
        clock[0] += 10

    elif state == "disabled":
        c.execute(
            "UPDATE users SET digest='!disabled' "
            "WHERE user_id=?",
            (ids[role],),
        )
        c.commit()

    else:
        c.execute(
            "DELETE FROM users WHERE user_id=?",
            (ids[role],),
        )
        c.commit()

    assert_status(
        401,
        lambda: invoke(
            c, tokens[role],
            ("GET", "/api/me"), read_role
        ),
    )


@pytest.mark.parametrize("role", ["02", "03", "invalid"])
def test_role_downgrade(environment, role):
    c, manager, ids, tokens, clock = environment

    c.execute(
        "UPDATE users SET role=? WHERE user_id=?",
        (role, ids["01"]),
    )
    c.commit()

    assert_status(
        403,
        lambda: invoke(
            c, tokens["01"],
            ("POST", "/api/users"), write_effect
        ),
    )

    assert c.execute(
        "SELECT COUNT(*) FROM effects"
    ).fetchone()[0] == 0


@pytest.mark.parametrize("failure", [
    "exception", "expiry", "revocation",
    "role_change", "disabled",
])
def test_write_rollback(environment, failure):
    c, manager, ids, tokens, clock = environment

    def operation(connection, actor):
        write_effect(connection, actor)

        if failure == "exception":
            raise RuntimeError("private database detail")

        if failure == "expiry":
            clock[0] += 10

        if failure == "revocation":
            manager.revoke(tokens["01"])

        if failure == "role_change":
            c.execute(
                "UPDATE users SET role='02' "
                "WHERE user_id=?",
                (ids["01"],),
            )

        if failure == "disabled":
            c.execute(
                "UPDATE users SET digest='!disabled' "
                "WHERE user_id=?",
                (ids["01"],),
            )

        return "must not escape"

    expected = {
        "exception": 503,
        "expiry": 401,
        "revocation": 401,
        "role_change": 403,
        "disabled": 401,
    }[failure]

    assert_status(
        expected,
        lambda: invoke(
            c, tokens["01"],
            ("POST", "/api/users"), operation
        ),
    )

    assert c.execute(
        "SELECT COUNT(*) FROM effects"
    ).fetchone()[0] == 0

    assert tuple(c.execute(
        "SELECT role,digest FROM users WHERE user_id=?",
        (ids["01"],),
    ).fetchone()) == ("01", "test-digest")

    assert not c.in_transaction


def test_successful_commit(environment):
    c, manager, ids, tokens, clock = environment

    assert invoke(
        c, tokens["01"],
        ("POST", "/api/users"), write_effect
    ) == "01"

    assert c.execute(
        "SELECT value FROM effects"
    ).fetchone()[0] == ids["01"]

    assert not c.in_transaction


def test_read_only_enforcement(environment):
    c, manager, ids, tokens, clock = environment

    assert_status(
        503,
        lambda: invoke(
            c, tokens["01"],
            ("GET", "/api/me"), write_effect
        ),
    )

    assert c.execute(
        "SELECT COUNT(*) FROM effects"
    ).fetchone()[0] == 0

    assert not c.in_transaction

    assert c.execute(
        "PRAGMA query_only"
    ).fetchone()[0] == 0


def test_active_transaction_rejected(environment):
    c, manager, ids, tokens, clock = environment

    c.execute("BEGIN")

    try:
        assert_status(
            503,
            lambda: invoke(
                c, tokens["01"],
                ("GET", "/api/me"), read_role
            ),
        )

        assert c.in_transaction
    finally:
        c.rollback()


def test_actor_immutable(environment):
    c, manager, ids, tokens, clock = environment

    def operation(connection, actor):
        actor["role"] = "01"

    assert_status(
        503,
        lambda: invoke(
            c, tokens["03"],
            ("GET", "/api/me"), operation
        ),
    )


def test_error_redaction(environment):
    c, manager, ids, tokens, clock = environment

    def operation(connection, actor):
        raise RuntimeError("SECRET_INTERNAL_DATABASE_PATH")

    with pytest.raises(HTTPException) as caught:
        invoke(
            c, tokens["01"],
            ("GET", "/api/me"), operation
        )

    assert caught.value.status_code == 503
    assert caught.value.detail == "Operation unavailable"


def test_resource_failure_redaction(environment):
    c, manager, ids, tokens, clock = environment

    def resource_check(connection, actor):
        raise RuntimeError("SECRET_PERMISSION_DETAILS")

    with pytest.raises(HTTPException) as caught:
        invoke(
            c, tokens["03"],
            ("GET", "/api/records"), read_role,
            resource_check=resource_check,
        )

    assert caught.value.status_code == 503
    assert caught.value.detail == "Operation unavailable"


def test_unexpected_resource_check(environment):
    c, manager, ids, tokens, clock = environment

    assert_status(
        403,
        lambda: invoke(
            c, tokens["01"],
            ("GET", "/api/me"), read_role,
            resource_check=lambda c, a: True,
        ),
    )


def test_resource_check_before_operation(environment):
    c, manager, ids, tokens, clock = environment
    sequence = []

    def resource_check(connection, actor):
        assert connection is c
        assert c.in_transaction
        sequence.append("resource")
        return True

    def operation(connection, actor):
        assert connection is c
        assert c.in_transaction
        sequence.append("operation")
        return actor["role"]

    assert invoke(
        c, tokens["03"],
        ("GET", "/api/records"), operation,
        resource_check=resource_check,
    ) == "03"

    assert sequence == ["resource", "operation"]


def test_recovery_after_failure(environment):
    c, manager, ids, tokens, clock = environment

    def broken(connection, actor):
        raise RuntimeError("failure")

    assert_status(
        503,
        lambda: invoke(
            c, tokens["01"],
            ("GET", "/api/me"), broken
        ),
    )

    assert invoke(
        c, tokens["01"],
        ("GET", "/api/me"), read_role
    ) == "01"
