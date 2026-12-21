import pytest

from backend.database.provider import sqlite3
from backend.database.migrations import _apply_legacy_schema

from backend.permissions.identity_lifecycle import (
    install_user_identity_protection,
)
from backend.permissions.department_repository import (
    install_department_schema,
    insert_department,
)
from backend.permissions.department_association import (
    install_department_association_schema,
)
from backend.permissions.department_constraints import (
    install_department_constraints,
)
from backend.permissions.record_identity import (
    install_record_identity_protection,
)
from backend.permissions.branch_attributes import (
    install_branch_attribute_protection,
)
from backend.permissions.permission_renewal import (
    install_renewal_permission_schema,
)
from backend.permissions.branch_binding import (
    install_branch_binding_schema,
)
from backend.permissions.metadata_constraints import (
    install_metadata_constraints,
)
from backend.permissions.target_constraints import (
    install_target_constraints,
    verify_existing_targets,
    TargetIntegrityError,
)

pytestmark = pytest.mark.security

NOW = "2026-12-02T00:00:00.000000+00:00"

TABLES = (
    ("individual_permissions_v2", "user_id"),
    ("department_permissions", "department_id"),
)


@pytest.fixture(params=(0, 1))
def db(request):
    c = sqlite3.connect(":memory:")

    try:
        c.execute("PRAGMA foreign_keys=ON")
        c.execute(
            f"PRAGMA recursive_triggers={request.param}"
        )
        c.execute("BEGIN IMMEDIATE")

        c.execute('''
            CREATE TABLE users (
                name TEXT PRIMARY KEY NOT NULL,
                digest TEXT NOT NULL,
                role TEXT NOT NULL
            )
        ''')

        c.execute('''
            CREATE TABLE records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                kind TEXT NOT NULL,
                platform TEXT NOT NULL DEFAULT '',
                part TEXT NOT NULL DEFAULT '',
                restricted INTEGER NOT NULL DEFAULT 0,
                filename TEXT,
                stored TEXT
            )
        ''')

        _apply_legacy_schema(c)

        c.execute(
            "INSERT INTO users(name,digest,role) "
            "VALUES ('admin','test-only','01')"
        )
        c.execute(
            "INSERT INTO users(name,digest,role) "
            "VALUES ('limited','test-only','03')"
        )
        c.execute(
            "INSERT INTO records(code,kind) "
            "VALUES ('ROOT','topic')"
        )
        c.execute(
            "INSERT INTO records(code,kind) "
            "VALUES ('ROOT','document')"
        )

        for installer in (
            install_user_identity_protection,
            install_department_schema,
            install_department_association_schema,
            install_department_constraints,
            install_record_identity_protection,
            install_branch_attribute_protection,
            install_renewal_permission_schema,
            install_branch_binding_schema,
            install_metadata_constraints,
            install_target_constraints,
        ):
            installer(c)

        admin = c.execute(
            "SELECT user_id FROM users WHERE name='admin'"
        ).fetchone()[0]

        limited = c.execute(
            "SELECT user_id FROM users WHERE name='limited'"
        ).fetchone()[0]

        department = insert_department(
            c, admin, "Engineering"
        )

        c.commit()
        c.execute("BEGIN IMMEDIATE")

        yield (
            c, admin, limited, department.department_id
        )

    finally:
        c.close()


def grant(
    db, definition, scope, target,
    effect="ALLOW", mode=""
):
    c, admin, limited, department = db
    table, column = definition

    subject = (
        limited if column == "user_id" else department
    )

    return c.execute(
        f'''
        INSERT {mode} INTO {table}(
            {column},scope,target,effect,
            description,reason,granted_by,created_at
        )
        VALUES (?,?,?,?,?,?,?,?)
        ''',
        (
            subject, scope, target, effect,
            "", "Integrity test", admin, NOW,
        ),
    ).lastrowid


@pytest.mark.parametrize("definition", TABLES)
@pytest.mark.parametrize("effect", ("ALLOW", "DENY"))
@pytest.mark.parametrize("scope,target", (
    ("category", "unknown"),
    ("category", "DOCUMENT"),
    ("category", "document "),
    ("category", "doc"),
    ("record", "0"),
    ("record", "01"),
    ("record", "-1"),
    ("record", "+1"),
    ("record", "1.0"),
    ("record", "1e0"),
    ("record", "999999"),
    ("record", "9223372036854775808"),
    ("record", "99999999999999999999"),
    ("record", "1 "),
    ("record", "1" + chr(0)),
    ("branch", "MISSING"),
    ("branch", "root"),
    ("branch", "ROOT--A"),
))
def test_invalid_targets(
    db, definition, effect, scope, target
):
    with pytest.raises(sqlite3.IntegrityError):
        grant(db, definition, scope, target, effect)

    c = db[0]
    table = definition[0]

    assert c.execute(
        f"SELECT COUNT(*) FROM {table}"
    ).fetchone()[0] == 0


@pytest.mark.parametrize("definition", TABLES)
@pytest.mark.parametrize("scope,target", (
    ("category", "document"),
    ("category", "catalog"),
    ("category", "image"),
    ("category", "aircraft"),
    ("category", "component"),
    ("category", "topic"),
    ("record", "1"),
    ("record", "2"),
    ("branch", "ROOT"),
))
def test_valid_targets(db, definition, scope, target):
    permission_id = grant(
        db, definition, scope, target
    )

    assert permission_id > 0
    assert verify_existing_targets(db[0]) is True


@pytest.mark.parametrize("definition", TABLES)
@pytest.mark.parametrize("mode", (
    "OR IGNORE", "OR REPLACE", "OR FAIL",
))
def test_conflict_modes_cannot_bypass(
    db, definition, mode
):
    with pytest.raises(sqlite3.IntegrityError):
        grant(
            db, definition,
            "record", "999999", mode=mode
        )


@pytest.mark.parametrize("definition", TABLES)
@pytest.mark.parametrize("effect", ("ALLOW", "DENY"))
def test_retired_record_history(
    db, definition, effect
):
    c = db[0]

    permission_id = grant(
        db, definition, "record", "2", effect
    )

    c.execute("DELETE FROM records WHERE id=2")

    table = definition[0]

    assert c.execute(
        f"SELECT target FROM {table} WHERE id=?",
        (permission_id,),
    ).fetchone()[0] == "2"

    assert verify_existing_targets(c) is True

    opposite = (
        "DENY" if effect == "ALLOW" else "ALLOW"
    )

    with pytest.raises(sqlite3.IntegrityError):
        grant(
            db, definition, "record", "2", opposite
        )

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize("definition", TABLES)
def test_historical_corruption_detected(
    db, definition
):
    c = db[0]
    table = definition[0]

    # Deliberate corruption in isolated memory fixture.
    c.execute(
        f"DROP TRIGGER {table}_target_integrity"
    )

    grant(db, definition, "record", "999999")

    with pytest.raises(TargetIntegrityError):
        verify_existing_targets(c)


@pytest.mark.parametrize("definition", TABLES)
def test_valid_grant_rollback(db, definition):
    c = db[0]
    table = definition[0]

    grant(db, definition, "record", "1")
    c.rollback()

    assert c.execute(
        f"SELECT COUNT(*) FROM {table}"
    ).fetchone()[0] == 0

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]


def test_installer_atomicity(db):
    c = db[0]

    c.execute(
        "DROP TRIGGER "
        "individual_permissions_v2_target_integrity"
    )

    # Second trigger already exists. Installation
    # must roll back creation of the first trigger.
    with pytest.raises(sqlite3.OperationalError):
        install_target_constraints(c)

    assert c.execute(
        "SELECT COUNT(*) FROM sqlite_master "
        "WHERE type='trigger' AND name=?",
        ("individual_permissions_v2_target_integrity",),
    ).fetchone()[0] == 0


def test_integrity(db):
    c = db[0]

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]

    assert c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
