"""Real HTTP permission audit atomicity and redaction."""

import pytest

from backend.permissions import audited_mutations as engine

from test_real_http_permission_payload import (
    environment,
    headers,
    payload,
    table,
    snapshot,
    search_ids,
)


PRIVATE = "PRIVATE_HTTP_AUDIT_FAILURE_SENTINEL"


def grant(e, origin, effect):

    return e.client.post(
        "/api/permissions/grant",
        headers=headers(e),
        json=payload(e, origin, effect),
    )


def revoke(e, origin, identity):

    return e.client.request(
        "DELETE",
        f"/api/permissions/{identity}",
        headers=headers(e),
        json={
            "origin": origin,
            "reason": "PRIVATE_REVOCATION_REASON",
        },
    )


def complete_snapshot(e):

    return (
        snapshot(e),
        tuple(
            tuple(row)
            for row in e.c.execute(
                "SELECT * FROM main.audit_logs "
                "ORDER BY rowid"
            ).fetchall()
        ),
    )


def audit_rows(e, origin, identity):

    return e.c.execute(
        """
        SELECT user_id,action,old_value,
               new_value,result,details
        FROM main.audit_logs
        WHERE module='permissions'
        AND target_type=?
        AND target_id=?
        ORDER BY rowid
        """,
        (
            origin + "_permission",
            str(identity),
        ),
    ).fetchall()


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "effect",
    ["ALLOW", "DENY"],
)
def test_http_audited_lifecycle(
    environment,
    origin,
    effect,
):

    e = environment

    response = grant(
        e, origin, effect
    )

    assert response.status_code == 200

    identity = e.c.execute(
        f"SELECT MAX(id) FROM {table(origin)}"
    ).fetchone()[0]

    rows = audit_rows(
        e, origin, identity
    )

    assert len(rows) == 1
    assert rows[0][0] == e.identities["admin"]
    assert rows[0][1] == "PERMISSION_GRANTED"
    assert rows[0][4] == "success"

    assert (
        2 in search_ids(e)
    ) == (effect == "ALLOW")

    response = revoke(
        e, origin, identity
    )

    assert response.status_code == 200

    rows = audit_rows(
        e, origin, identity
    )

    assert len(rows) == 2
    assert rows[1][0] == e.identities["admin"]
    assert rows[1][1] == "PERMISSION_REVOKED"
    assert rows[1][4] == "success"

    assert "PRIVATE_REVOCATION_REASON" not in str(
        [tuple(row) for row in rows]
    )

    assert 2 not in search_ids(e)


@pytest.mark.parametrize(
    "origin",
    ["individual", "department"],
)
@pytest.mark.parametrize(
    "effect",
    ["ALLOW", "DENY"],
)
@pytest.mark.parametrize(
    "operation",
    ["grant", "revoke"],
)
@pytest.mark.parametrize(
    "failure",
    [
        "before_audit",
        "after_audit",
        "missing_event",
        "database_trigger",
    ],
)
def test_http_audit_failure_nonmutation(
    environment,
    origin,
    effect,
    operation,
    failure,
    monkeypatch,
):

    e = environment

    identity = None

    if operation == "revoke":

        assert grant(
            e, origin, effect
        ).status_code == 200

        identity = e.c.execute(
            f"SELECT MAX(id) FROM {table(origin)}"
        ).fetchone()[0]

    before = complete_snapshot(e)

    visible_before = search_ids(e)

    original = engine.write_permission_audit

    def injected(*args, **kwargs):

        if failure == "missing_event":
            return "missing-event"

        if failure == "after_audit":
            original(*args, **kwargs)

        raise RuntimeError(PRIVATE)

    if failure == "database_trigger":

        e.c.execute(
            """
            CREATE TRIGGER test_http_audit_failure
            BEFORE INSERT ON audit_logs
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'PRIVATE_HTTP_AUDIT_FAILURE_SENTINEL'
                );
            END
            """
        )

        e.c.commit()

    else:

        monkeypatch.setattr(
            engine,
            "write_permission_audit",
            injected,
        )

    if operation == "grant":

        response = grant(
            e, origin, effect
        )

    else:

        response = revoke(
            e, origin, identity
        )

    assert response.status_code == 503

    assert response.json() == {
        "detail": "Operation unavailable",
    }

    assert PRIVATE not in response.text
    assert PRIVATE not in str(response.headers)

    assert not e.c.in_transaction

    assert complete_snapshot(e) == before

    assert search_ids(e) == visible_before

    assert e.c.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert e.c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
