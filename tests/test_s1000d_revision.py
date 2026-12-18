import pytest
import uuid

from test_s1000d_repository import connection, sample

from backend.s1000d.repository import (
    store_data_module,
    RepositoryError
)

from backend.s1000d.revision import (
    get_revision,
    get_revision_history,
    get_current_revision,
    check_release_readiness,
    change_revision_status,
    RevisionError,
    RevisionPermissionError,
    RevisionStateError,
    ReleaseValidationError
)


@pytest.fixture
def actors(connection):
    result = {}

    for role in ("01", "02", "03"):
        name = "revision-test-" + role + "-" + uuid.uuid4().hex

        connection.execute(
            "INSERT INTO users(name,role,salt,digest) "
            "VALUES(?,?,?,?)",
            (name, role, "test", "test")
        )

        row = connection.execute(
            "SELECT user_id, name, role FROM users "
            "WHERE name=?",
            (name,)
        ).fetchone()

        assert row is not None
        assert row["user_id"]

        result[role] = dict(row)

    connection.commit()
    return result


@pytest.fixture
def imported(connection, sample):
    return store_data_module(connection, sample)


def set_test_status(connection, revision_id, status):
    connection.execute(
        "UPDATE s1000d_revisions SET status=? WHERE id=?",
        (status, revision_id)
    )
    connection.commit()


def test_revision_retrieval(connection, imported):
    row = get_revision(connection, imported["revision_id"])

    assert row["id"] == imported["revision_id"]
    assert row["status"] == "draft"
    assert row["issue_number"] == "001"


def test_missing_revision(connection):
    with pytest.raises(RevisionError):
        get_revision(connection, "missing-id")


def test_revision_history(connection, sample, imported):
    second = store_data_module(
        connection,
        sample.replace(
            b'issueNumber="001"',
            b'issueNumber="002"'
        )
    )

    rows = get_revision_history(
        connection, imported["module_id"]
    )

    assert len(rows) == 2
    assert rows[0]["id"] == second["revision_id"]
    assert rows[1]["id"] == imported["revision_id"]


def test_language_history(connection, sample, imported):
    translated = sample.replace(
        b'languageIsoCode="en"',
        b'languageIsoCode="tr"'
    ).replace(
        b'countryIsoCode="US"',
        b'countryIsoCode="TR"'
    )

    second = store_data_module(connection, translated)

    rows = get_revision_history(
        connection, imported["module_id"], "tr", "TR"
    )

    assert len(rows) == 1
    assert rows[0]["id"] == second["revision_id"]


def test_draft_not_current(connection, imported):
    assert get_current_revision(
        connection, imported["module_id"], "en", "US"
    ) is None


def test_current_released(connection, imported):
    set_test_status(
        connection, imported["revision_id"], "released"
    )

    row = get_current_revision(
        connection, imported["module_id"], "en", "US"
    )

    assert row["id"] == imported["revision_id"]


def test_latest_released(connection, sample, imported):
    second = store_data_module(
        connection,
        sample.replace(
            b'issueNumber="001"',
            b'issueNumber="002"'
        )
    )

    for item in (imported, second):
        set_test_status(
            connection, item["revision_id"], "released"
        )

    row = get_current_revision(
        connection, imported["module_id"], "en", "US"
    )

    assert row["id"] == second["revision_id"]


def test_newer_draft_not_current(connection, sample, imported):
    set_test_status(
        connection, imported["revision_id"], "released"
    )

    store_data_module(
        connection,
        sample.replace(
            b'issueNumber="001"',
            b'issueNumber="002"'
        )
    )

    row = get_current_revision(
        connection, imported["module_id"], "en", "US"
    )

    assert row["id"] == imported["revision_id"]


def test_current_language_isolation(connection, imported):
    set_test_status(
        connection, imported["revision_id"], "released"
    )

    assert get_current_revision(
        connection, imported["module_id"], "tr", "TR"
    ) is None


@pytest.mark.security
def test_release_readiness_locked(connection, imported):
    result = check_release_readiness(
        connection, imported["revision_id"]
    )

    assert result["ready"] is False
    assert result["reasons"]


@pytest.mark.security
def test_release_blocked(connection, imported, actors):
    with pytest.raises(ReleaseValidationError):
        change_revision_status(
            connection,
            imported["revision_id"],
            "released",
            actors["01"]
        )

    assert get_revision(
        connection, imported["revision_id"]
    )["status"] == "draft"

    assert not connection.in_transaction


@pytest.mark.security
@pytest.mark.parametrize("role", ["02", "03"])
def test_non_admin_denied(
    connection, imported, actors, role
):
    with pytest.raises(RevisionPermissionError):
        change_revision_status(
            connection,
            imported["revision_id"],
            "released",
            actors[role]
        )

    assert not connection.in_transaction


@pytest.mark.security
def test_forged_admin_denied(connection, imported, actors):
    forged = dict(actors["02"])
    forged["role"] = "01"

    with pytest.raises(RevisionPermissionError):
        change_revision_status(
            connection,
            imported["revision_id"],
            "released",
            forged
        )


@pytest.mark.security
def test_disabled_admin_denied(connection, imported, actors):
    connection.execute(
        "UPDATE users SET digest='!disabled' WHERE name=?",
        (actors["01"]["name"],)
    )
    connection.commit()

    with pytest.raises(RevisionPermissionError):
        change_revision_status(
            connection,
            imported["revision_id"],
            "released",
            actors["01"]
        )


@pytest.mark.security
def test_invalid_status(connection, imported, actors):
    with pytest.raises(RevisionStateError):
        change_revision_status(
            connection,
            imported["revision_id"],
            "unknown",
            actors["01"]
        )


@pytest.mark.security
def test_same_status_denied(connection, imported, actors):
    with pytest.raises(RevisionStateError):
        change_revision_status(
            connection,
            imported["revision_id"],
            "draft",
            actors["01"]
        )


@pytest.mark.security
def test_draft_to_obsolete_denied(
    connection, imported, actors
):
    with pytest.raises(RevisionStateError):
        change_revision_status(
            connection,
            imported["revision_id"],
            "obsolete",
            actors["01"]
        )


def test_released_to_obsolete(connection, imported, actors):
    rid = imported["revision_id"]

    set_test_status(connection, rid, "released")

    result = change_revision_status(
        connection, rid, "obsolete", actors["01"]
    )

    assert result["status"] == "obsolete"
    assert not connection.in_transaction

    assert get_current_revision(
        connection, imported["module_id"], "en", "US"
    ) is None


@pytest.mark.security
@pytest.mark.parametrize("target", ["draft", "released"])
def test_obsolete_cannot_reactivate(
    connection, imported, actors, target
):
    rid = imported["revision_id"]

    set_test_status(connection, rid, "obsolete")

    with pytest.raises(RevisionStateError):
        change_revision_status(
            connection, rid, target, actors["01"]
        )


@pytest.mark.security
def test_checksum_failure(connection, imported):
    rid = imported["revision_id"]

    connection.execute(
        "UPDATE s1000d_revisions "
        "SET xml_content=? WHERE id=?",
        (b"<tampered/>", rid)
    )
    connection.commit()

    with pytest.raises(RepositoryError):
        check_release_readiness(connection, rid)


def test_audit_event(connection, imported, actors):
    rid = imported["revision_id"]

    set_test_status(connection, rid, "released")

    change_revision_status(
        connection, rid, "obsolete", actors["01"]
    )

    row = connection.execute(
        "SELECT * FROM audit_logs "
        "WHERE target_id=? AND action=?",
        (rid, "REVISION_STATUS_CHANGED")
    ).fetchone()

    assert row is not None
    assert row["module"] == "s1000d"
    assert row["result"] == "success"
    assert row["username"] == actors["01"]["name"]


@pytest.mark.security
def test_transaction_rollback(
    connection, imported, actors, monkeypatch
):
    rid = imported["revision_id"]

    set_test_status(connection, rid, "released")

    def fail_audit(*args, **kwargs):
        raise RuntimeError("Simulated audit failure")

    monkeypatch.setattr(
        "backend.s1000d.revision.log_event",
        fail_audit
    )

    with pytest.raises(RuntimeError):
        change_revision_status(
            connection, rid, "obsolete", actors["01"]
        )

    assert get_revision(
        connection, rid
    )["status"] == "released"

    assert not connection.in_transaction


@pytest.mark.security
def test_busy_connection_rejected(
    connection, imported, actors
):
    connection.execute("BEGIN")

    try:
        with pytest.raises(RevisionError):
            change_revision_status(
                connection,
                imported["revision_id"],
                "released",
                actors["01"]
            )

        assert connection.in_transaction

    finally:
        connection.rollback()
