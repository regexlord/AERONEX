from datetime import datetime, timezone, timedelta
from types import SimpleNamespace
import uuid

import pytest

from test_migration_v5_schema import v4

from backend.database.atomic_migration_v5 import (
    prepare_atomic_v5_candidate,
)
from backend.permissions.schema_fingerprint import (
    schema_fingerprint,
)
from backend.permissions.batch_metadata import (
    decode_permission_metadata,
    load_subject_metadata,
)
from backend.permissions.permission_lifecycle import (
    load_permission_metadata,
    revoke_permission,
    PermissionLifecycleError,
)
from backend.permissions.model import (
    PermissionRule,
    PermissionOrigin,
    PermissionScope,
    PermissionEffect,
)
from backend.permissions.identity_renewal import (
    grant_permission_by_identity,
)
from backend.permissions.permission_metadata import (
    permission_status,
    PermissionStatus,
)

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)
CREATED = NOW - timedelta(days=2)
STAMP = CREATED.isoformat(timespec="microseconds")


@pytest.fixture(params=(0, 1))
def candidate(request):

    generator = v4.__wrapped__(
        SimpleNamespace(param=request.param)
    )

    c = next(generator)

    try:

        c.execute("DELETE FROM user_permissions")

        admin = c.execute(
            "SELECT user_id FROM users "
            "WHERE role='01' LIMIT 1"
        ).fetchone()[0]

        limited = c.execute(
            "SELECT user_id FROM users "
            "WHERE role='03' LIMIT 1"
        ).fetchone()[0]

        c.executemany(
            """
            INSERT INTO records
            (id,code,title,kind,platform,part,restricted)
            VALUES (?,'ROOT',?,'document','','',0)
            """,
            (
                (i, "Synthetic " + str(i))
                for i in range(3, 43)
            ),
        )

        c.commit()
        c.execute("BEGIN IMMEDIATE")

        prepare_atomic_v5_candidate(
            c,
            expected_source_schema_sha256=(
                schema_fingerprint(c)
            ),
            now=NOW,
        )

        department = str(uuid.uuid4())

        c.execute(
            """
            INSERT INTO departments
            (
                department_id,name,name_key,description,
                is_active,created_by,created_at,updated_at
            )
            VALUES (
                ?, 'Engineering','engineering','',
                1,?,?,?
            )
            """,
            (department, admin, STAMP, STAMP),
        )

        yield c, admin, limited, department

    finally:

        generator.close()


@pytest.fixture(params=tuple(PermissionOrigin))
def subject(candidate, request):

    c, admin, limited, department = candidate
    origin = request.param

    subject_id = (
        limited
        if origin is PermissionOrigin.INDIVIDUAL
        else department
    )

    return c, admin, origin, subject_id


def grant(subject, record_id, mode="active"):

    c, admin, origin, subject_id = subject

    expires = None

    if mode == "expired":

        expires = NOW - timedelta(days=1)

    result = grant_permission_by_identity(
        c,
        admin,
        subject_id,
        PermissionRule(
            PermissionScope.RECORD,
            str(record_id),
            PermissionEffect.ALLOW,
            origin,
        ),
        reason="Batch metadata test",
        description="Synthetic permission",
        expires_at=expires,
        now=CREATED,
    )

    permission_id = (
        result
        if type(result) is int
        else result.permission_id
    )

    if mode == "revoked":

        revoke_permission(
            c,
            admin,
            origin,
            permission_id,
            reason="Test revocation",
            now=NOW - timedelta(hours=1),
        )

    return permission_id


def test_empty_subject(subject):

    c, _, origin, subject_id = subject

    assert load_subject_metadata(
        c, origin, subject_id
    ) == {}


@pytest.mark.parametrize(
    "mode",
    ("active", "expired", "revoked"),
)
def test_single_equivalence(subject, mode):

    c, _, origin, subject_id = subject

    permission_id = grant(subject, 2, mode)

    actual = load_subject_metadata(
        c, origin, subject_id
    )

    expected = load_permission_metadata(
        c, origin, permission_id
    )

    assert actual == {permission_id: expected}

    expected_status = {
        "active": PermissionStatus.ACTIVE,
        "expired": PermissionStatus.EXPIRED,
        "revoked": PermissionStatus.REVOKED,
    }[mode]

    assert permission_status(
        actual[permission_id], now=NOW
    ) is expected_status


@pytest.mark.parametrize("density", (1, 10, 40))
def test_batch_equivalence(subject, density):

    c, _, origin, subject_id = subject

    ids = []

    for index in range(density):

        mode = (
            "active", "expired", "revoked"
        )[index % 3]

        ids.append(
            grant(subject, index + 3, mode)
        )

    expected = {
        permission_id: load_permission_metadata(
            c, origin, permission_id
        )
        for permission_id in ids
    }

    actual = load_subject_metadata(
        c, origin, subject_id
    )

    assert actual == expected
    assert list(actual) == sorted(ids)


@pytest.mark.parametrize("density", (1, 10, 40))
def test_query_count(subject, density):

    c, _, origin, subject_id = subject

    for index in range(density):

        grant(subject, index + 3)

    statements = []

    c.set_trace_callback(statements.append)

    try:

        actual = load_subject_metadata(
            c, origin, subject_id
        )

    finally:

        c.set_trace_callback(None)

    assert len(actual) == density

    selects = [
        sql for sql in statements
        if sql.lstrip().upper().startswith("SELECT")
    ]

    assert len(selects) == 1
    assert len(statements) == 2


def test_revocation_freshness(subject):

    c, admin, origin, subject_id = subject

    permission_id = grant(subject, 2)

    first = load_subject_metadata(
        c, origin, subject_id
    )

    assert permission_status(
        first[permission_id], now=NOW
    ) is PermissionStatus.ACTIVE

    revoke_permission(
        c,
        admin,
        origin,
        permission_id,
        reason="Freshness check",
        now=NOW,
    )

    second = load_subject_metadata(
        c, origin, subject_id
    )

    assert permission_status(
        second[permission_id], now=NOW
    ) is PermissionStatus.REVOKED


def test_rollback_freshness(subject):

    c, _, origin, subject_id = subject

    c.execute("SAVEPOINT metadata_test")

    permission_id = grant(subject, 2)

    assert permission_id in load_subject_metadata(
        c, origin, subject_id
    )

    c.execute("ROLLBACK TO metadata_test")
    c.execute("RELEASE metadata_test")

    assert load_subject_metadata(
        c, origin, subject_id
    ) == {}


def test_no_transaction(subject):

    c, _, origin, subject_id = subject

    c.rollback()

    with pytest.raises(Exception):

        load_subject_metadata(
            c, origin, subject_id
        )


def test_foreign_keys_disabled(subject):

    c, _, origin, subject_id = subject

    c.commit()
    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN")

    with pytest.raises(Exception):

        load_subject_metadata(
            c, origin, subject_id
        )


@pytest.mark.parametrize(
    "invalid_origin",
    (None, "", "INDIVIDUAL", 1, True),
)
def test_invalid_origin(subject, invalid_origin):

    c, _, _, subject_id = subject

    with pytest.raises(PermissionLifecycleError):

        load_subject_metadata(
            c, invalid_origin, subject_id
        )


@pytest.mark.parametrize(
    "invalid_id",
    (None, "", "invalid", 1, True),
)
def test_invalid_subject(subject, invalid_id):

    c, _, origin, _ = subject

    with pytest.raises(Exception):

        load_subject_metadata(
            c, origin, invalid_id
        )


@pytest.mark.parametrize(
    "index,value",
    (
        (0, "invalid"),
        (0, None),
        (1, ""),
        (1, " "),
        (1, "bad\x00reason"),
        (2, "bad\x00description"),
        (2, None),
        (3, "invalid"),
        (3, "2026-11-30T00:00:00"),
        (3, "2026-11-30T00:00:00+00:00"),
        (3, "2026-11-30T01:00:00.000000+01:00"),
        (4, "2026-11-29T00:00:00.000000+00:00"),
        (5, STAMP),
        (6, "invalid"),
        (7, "Incomplete revocation"),
    ),
)
def test_corrupt_metadata(index, value):

    row = [
        str(uuid.uuid4()),
        "Valid reason",
        "Valid description",
        STAMP,
        None,
        None,
        None,
        None,
    ]

    row[index] = value

    with pytest.raises(PermissionLifecycleError):

        decode_permission_metadata(row)


@pytest.mark.parametrize("length", (0, 1, 7, 9))
def test_invalid_row_length(length):

    with pytest.raises(PermissionLifecycleError):

        decode_permission_metadata(
            [None] * length
        )


def test_subject_isolation(candidate):

    c, admin, limited, department = candidate

    individual = (
        c, admin,
        PermissionOrigin.INDIVIDUAL,
        limited,
    )

    departmental = (
        c, admin,
        PermissionOrigin.DEPARTMENT,
        department,
    )

    individual_id = grant(individual, 2)
    department_id = grant(departmental, 3)

    individual_rows = load_subject_metadata(
        c,
        PermissionOrigin.INDIVIDUAL,
        limited,
    )

    department_rows = load_subject_metadata(
        c,
        PermissionOrigin.DEPARTMENT,
        department,
    )

    assert set(individual_rows) == {individual_id}
    assert set(department_rows) == {department_id}

    assert load_subject_metadata(
        c,
        PermissionOrigin.INDIVIDUAL,
        str(uuid.uuid4()),
    ) == {}
