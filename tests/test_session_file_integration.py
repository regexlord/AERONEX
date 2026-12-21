"""Real session, SQLite and Windows file integration."""

from contextlib import contextmanager

import pytest

from fastapi import HTTPException

from test_batch_authorization_v9 import (
    candidate,
    DEPARTMENT,
)

from test_session_bound_permissions import session_case

from backend.database.transactions import write_transaction

from backend.permissions.session_bound_permissions import (
    grant_session_permission,
    revoke_session_permission,
)

from backend.permissions.session_bound_reads import (
    authorize_session_records,
)

from backend.permissions.model import (
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
    PermissionRule,
)

from backend.documents import session_bound_file_access as access


NAME = "a" * 32 + ".pdf"
OTHER_NAME = "b" * 32 + ".pdf"

PAYLOAD = b"AERONEX protected synthetic file"
OTHER_PAYLOAD = b"AERONEX separate synthetic file"


@pytest.fixture
def file_case(session_case, tmp_path):

    c, admin, viewer, limited, manager, tokens, clock = session_case

    root = tmp_path / "files"
    root.mkdir()

    (root / NAME).write_bytes(PAYLOAD)
    (root / OTHER_NAME).write_bytes(OTHER_PAYLOAD)

    rows = c.execute(
        """
        SELECT id, kind, code
        FROM main.records
        WHERE kind != 'topic'
        ORDER BY id
        """
    ).fetchall()

    assert len(rows) >= 2

    record_id, kind, code = rows[0]
    other_id, other_kind, other_code = rows[1]

    with write_transaction(c):

        c.execute(
            """
            UPDATE main.records
            SET stored = ?, filename = ?
            WHERE id = ?
            """,
            (NAME, "document.pdf", record_id),
        )

        c.execute(
            """
            UPDATE main.records
            SET stored = ?, filename = ?
            WHERE id = ?
            """,
            (OTHER_NAME, "other.pdf", other_id),
        )

    assert not c.in_transaction

    return {
        "c": c,
        "admin": admin,
        "viewer": viewer,
        "limited": limited,
        "manager": manager,
        "tokens": tokens,
        "clock": clock,
        "root": root,
        "record_id": record_id,
        "other_id": other_id,
        "kind": kind,
        "code": code,
    }


def open_file(case, role, record_id=None):

    if record_id is None:
        record_id = case["record_id"]

    return access.open_session_record_file(
        case["c"],
        case["tokens"][role],
        record_id,
        storage_root=case["root"],
    )


def read_file(case, role, record_id=None):

    with open_file(case, role, record_id) as stream:

        assert not case["c"].in_transaction

        payload = stream.read()

    assert stream.closed

    return payload


def assert_denied(case, role, record_id=None):

    with pytest.raises(HTTPException) as error:

        with open_file(case, role, record_id):

            pytest.fail("Unauthorized file exposed")

    assert error.value.status_code == 404
    assert not case["c"].in_transaction


def grant(case, origin, scope, target, effect):

    subject = (
        case["limited"]
        if origin == PermissionOrigin.INDIVIDUAL
        else DEPARTMENT
    )

    rule = PermissionRule(
        scope,
        target,
        effect,
        origin,
    )

    result = grant_session_permission(
        case["c"],
        case["tokens"]["admin"],
        subject,
        rule,
        reason="Synthetic integration test",
    )

    permission_id = (
        result
        if type(result) is int
        else result.permission_id
    )

    assert type(permission_id) is int
    assert permission_id > 0
    assert not case["c"].in_transaction

    return permission_id


def revoke(case, origin, permission_id):

    revoke_session_permission(
        case["c"],
        case["tokens"]["admin"],
        origin,
        permission_id,
        reason="Synthetic revocation test",
    )

    assert not case["c"].in_transaction


def target_for(case, scope):

    if scope == PermissionScope.RECORD:
        return str(case["record_id"])

    if scope == PermissionScope.CATEGORY:
        return case["kind"]

    if scope == PermissionScope.BRANCH:
        return case["code"].split("-")[0]

    raise AssertionError("Unexpected scope")


@pytest.mark.parametrize("role", ("admin", "viewer"))
def test_privileged_real_file_read(file_case, role):

    assert read_file(file_case, role) == PAYLOAD

    assert read_file(
        file_case,
        role,
        file_case["other_id"],
    ) == OTHER_PAYLOAD


def test_limited_default_deny(file_case):

    assert_denied(file_case, "limited")


@pytest.mark.parametrize("origin", tuple(PermissionOrigin))
@pytest.mark.parametrize("scope", tuple(PermissionScope))
def test_real_grant_file_access(file_case, origin, scope):

    assert_denied(file_case, "limited")

    grant(
        file_case,
        origin,
        scope,
        target_for(file_case, scope),
        PermissionEffect.ALLOW,
    )

    assert read_file(file_case, "limited") == PAYLOAD


@pytest.mark.parametrize("origin", tuple(PermissionOrigin))
def test_exact_record_isolation(file_case, origin):

    grant(
        file_case,
        origin,
        PermissionScope.RECORD,
        str(file_case["record_id"]),
        PermissionEffect.ALLOW,
    )

    assert read_file(file_case, "limited") == PAYLOAD

    assert_denied(
        file_case,
        "limited",
        file_case["other_id"],
    )


@pytest.mark.parametrize("allow_origin", tuple(PermissionOrigin))
@pytest.mark.parametrize("deny_origin", tuple(PermissionOrigin))
def test_real_deny_precedence(
    file_case, allow_origin, deny_origin
):

    grant(
        file_case,
        allow_origin,
        PermissionScope.CATEGORY,
        file_case["kind"],
        PermissionEffect.ALLOW,
    )

    assert read_file(file_case, "limited") == PAYLOAD

    grant(
        file_case,
        deny_origin,
        PermissionScope.RECORD,
        str(file_case["record_id"]),
        PermissionEffect.DENY,
    )

    assert_denied(file_case, "limited")

    assert read_file(file_case, "admin") == PAYLOAD
    assert read_file(file_case, "viewer") == PAYLOAD


@pytest.mark.parametrize("origin", tuple(PermissionOrigin))
@pytest.mark.parametrize("scope", tuple(PermissionScope))
def test_allow_revocation_next_request(
    file_case, origin, scope
):

    permission_id = grant(
        file_case,
        origin,
        scope,
        target_for(file_case, scope),
        PermissionEffect.ALLOW,
    )

    assert read_file(file_case, "limited") == PAYLOAD

    revoke(file_case, origin, permission_id)

    assert_denied(file_case, "limited")


@pytest.mark.parametrize("origin", tuple(PermissionOrigin))
def test_deny_revocation_next_request(file_case, origin):

    grant(
        file_case,
        PermissionOrigin.INDIVIDUAL,
        PermissionScope.CATEGORY,
        file_case["kind"],
        PermissionEffect.ALLOW,
    )

    permission_id = grant(
        file_case,
        origin,
        PermissionScope.RECORD,
        str(file_case["record_id"]),
        PermissionEffect.DENY,
    )

    assert_denied(file_case, "limited")

    revoke(file_case, origin, permission_id)

    assert read_file(file_case, "limited") == PAYLOAD


@pytest.mark.parametrize(
    "token",
    (None, "", "invalid", "a" * 64),
)
def test_invalid_session(file_case, token):

    with pytest.raises(HTTPException) as error:

        with access.open_session_record_file(
            file_case["c"],
            token,
            file_case["record_id"],
            storage_root=file_case["root"],
        ):

            pytest.fail("Invalid session exposed file")

    assert error.value.status_code in (401, 403)
    assert not file_case["c"].in_transaction


@pytest.mark.parametrize("role", ("admin", "viewer", "limited"))
def test_expired_session(file_case, role):

    file_case["clock"][0] += 121

    with pytest.raises(HTTPException) as error:

        with open_file(file_case, role):

            pytest.fail("Expired session exposed file")

    assert error.value.status_code in (401, 403)
    assert not file_case["c"].in_transaction


@pytest.mark.parametrize("role", ("admin", "viewer", "limited"))
def test_disabled_user(file_case, role):

    c = file_case["c"]

    with write_transaction(c):

        c.execute(
            """
            UPDATE main.users
            SET digest = '!disabled'
            WHERE user_id = ?
            """,
            (file_case[role],),
        )

    with pytest.raises(HTTPException) as error:

        with open_file(file_case, role):

            pytest.fail("Disabled user exposed file")

    assert error.value.status_code in (401, 403)
    assert not c.in_transaction


@pytest.mark.parametrize("role", ("admin", "viewer"))
def test_role_demotion(file_case, role):

    assert read_file(file_case, role) == PAYLOAD

    c = file_case["c"]

    with write_transaction(c):

        c.execute(
            """
            UPDATE main.users
            SET role = '03'
            WHERE user_id = ?
            """,
            (file_case[role],),
        )

    assert_denied(file_case, role)


def test_department_deactivation(file_case):

    grant(
        file_case,
        PermissionOrigin.DEPARTMENT,
        PermissionScope.RECORD,
        str(file_case["record_id"]),
        PermissionEffect.ALLOW,
    )

    assert read_file(file_case, "limited") == PAYLOAD

    with write_transaction(file_case["c"]):

        file_case["c"].execute(
            """
            UPDATE main.departments
            SET is_active = 0
            WHERE department_id = ?
            """,
            (DEPARTMENT,),
        )

    assert_denied(file_case, "limited")


def test_department_membership_removal(file_case):

    grant(
        file_case,
        PermissionOrigin.DEPARTMENT,
        PermissionScope.RECORD,
        str(file_case["record_id"]),
        PermissionEffect.ALLOW,
    )

    assert read_file(file_case, "limited") == PAYLOAD

    with write_transaction(file_case["c"]):

        file_case["c"].execute(
            """
            UPDATE main.users
            SET department_id = NULL
            WHERE user_id = ?
            """,
            (file_case["limited"],),
        )

    assert_denied(file_case, "limited")


@pytest.mark.parametrize("role", ("admin", "viewer"))
def test_missing_record(file_case, role):

    assert_denied(file_case, role, 9223372036854775807)


@pytest.mark.parametrize("role", ("admin", "viewer"))
def test_topic_cannot_open_file(file_case, role):

    topic_id = file_case["c"].execute(
        """
        SELECT id
        FROM main.records
        WHERE kind = 'topic'
        ORDER BY id
        LIMIT 1
        """
    ).fetchone()[0]

    with write_transaction(file_case["c"]):

        file_case["c"].execute(
            """
            UPDATE main.records
            SET stored = ?, filename = ?
            WHERE id = ?
            """,
            (NAME, "topic.pdf", topic_id),
        )

    assert_denied(file_case, role, topic_id)


def test_missing_physical_file(file_case):

    (file_case["root"] / NAME).unlink()

    assert_denied(file_case, "admin")


@pytest.mark.parametrize(
    "stored",
    (
        "../document.pdf",
        NAME + ":secret",
        NAME + ".",
        "a" * 32 + ".exe",
        None,
    ),
)
def test_corrupt_storage_metadata(file_case, stored):

    with write_transaction(file_case["c"]):

        file_case["c"].execute(
            """
            UPDATE main.records
            SET stored = ?
            WHERE id = ?
            """,
            (stored, file_case["record_id"]),
        )

    assert_denied(file_case, "admin")


def test_denied_request_never_opens_storage(
    file_case, monkeypatch
):

    calls = []

    @contextmanager
    def forbidden(*args, **kwargs):

        calls.append(True)

        pytest.fail("Denied request touched storage")

        yield

    monkeypatch.setattr(
        access,
        "open_windows_storage_file",
        forbidden,
    )

    assert_denied(file_case, "limited")

    assert calls == []


def test_consumer_failure_cleanup(file_case):

    with pytest.raises(
        RuntimeError,
        match="Synthetic consumer failure",
    ):

        with open_file(file_case, "admin") as stream:

            assert stream.read(1)

            raise RuntimeError("Synthetic consumer failure")

    assert stream.closed
    assert not file_case["c"].in_transaction

    (file_case["root"] / NAME).unlink()


def test_busy_connection_rejected(file_case):

    c = file_case["c"]

    c.execute("BEGIN")

    try:

        with pytest.raises(
            RuntimeError,
            match="Idle connection required",
        ):

            with open_file(file_case, "admin"):

                pytest.fail("Busy connection accepted")

        assert c.in_transaction

    finally:

        c.rollback()


@pytest.mark.parametrize("role", ("admin", "viewer", "limited"))
def test_file_access_matches_real_engine(file_case, role):

    c = file_case["c"]

    ids = (
        file_case["record_id"],
        file_case["other_id"],
    )

    decisions = authorize_session_records(
        c,
        file_case["tokens"][role],
        ids,
    )

    assert len(decisions) == len(ids)

    for record_id, allowed in zip(ids, decisions):

        if allowed:

            expected = (
                PAYLOAD
                if record_id == file_case["record_id"]
                else OTHER_PAYLOAD
            )

            assert read_file(
                file_case, role, record_id
            ) == expected

        else:

            assert_denied(file_case, role, record_id)
