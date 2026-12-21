import pytest

from backend.database.provider import sqlite3

from backend.permissions.schema_fingerprint import (
    canonical_sql,
    schema_inventory,
    schema_fingerprint,
    verify_schema_fingerprint,
    SchemaVerificationError,
)

from backend.permissions.reference_integrity import (
    verify_permission_references,
)

from test_permission_target_constraints_v2 import db

pytestmark = pytest.mark.security


@pytest.mark.parametrize("first,second", (
    (
        "CREATE TABLE users(id INTEGER)",
        "CREATE TABLE users ( id INTEGER )",
    ),
    (
        "SELECT 1,2",
        "SELECT\n 1,\n 2",
    ),
    (
        "CHECK(value>=1)",
        "CHECK ( value >= 1 )",
    ),
    (
        "SELECT 'a  b'",
        "SELECT   'a  b'",
    ),
    (
        "SELECT 'it''s valid'",
        "SELECT\n'it''s valid'",
    ),
    (
        'SELECT "column name"',
        'SELECT   "column name"',
    ),
    (
        "SELECT [column name]",
        "SELECT  [column name]",
    ),
    (
        "SELECT `column name`",
        "SELECT   `column name`",
    ),
    (
        "SELECT 1e-3",
        "SELECT   1e-3",
    ),
    (
        "SELECT X'ABCD'",
        "SELECT  X'ABCD'",
    ),
    (
        "SELECT 1 /* comment */",
        "SELECT  1  /* comment */",
    ),
    (
        "SELECT 1 -- comment\nFROM t",
        "SELECT 1 -- comment\r\n FROM t",
    ),
))
def test_formatting_equivalence(first, second):
    assert canonical_sql(first) == canonical_sql(second)


@pytest.mark.parametrize("first,second", (
    (
        "CHECK(value>=1)",
        "CHECK(value>1)",
    ),
    (
        "CHECK(value=1)",
        "CHECK(value=2)",
    ),
    (
        "SELECT 'ALLOW'",
        "SELECT 'DENY'",
    ),
    (
        "SELECT 'a  b'",
        "SELECT 'a b'",
    ),
    (
        "SELECT ' a'",
        "SELECT 'a'",
    ),
    (
        'SELECT "a b"',
        'SELECT "ab"',
    ),
    (
        "SELECT [a b]",
        "SELECT [ab]",
    ),
    (
        "SELECT 12",
        "SELECT 1 2",
    ),
    (
        "SELECT ab",
        "SELECT a b",
    ),
    (
        "SELECT 1<=2",
        "SELECT 1< =2",
    ),
    (
        "SELECT 1||2",
        "SELECT 1| |2",
    ),
    (
        "SELECT 1--2",
        "SELECT 1- -2",
    ),
    (
        "SELECT 1e-3",
        "SELECT 1e-4",
    ),
    (
        "SELECT X'AB'",
        "SELECT X'AC'",
    ),
    (
        "ON DELETE RESTRICT",
        "ON DELETE CASCADE",
    ),
    (
        "RAISE(ABORT,'Denied')",
        "RAISE(IGNORE)",
    ),
    (
        "SELECT 1 /* first */",
        "SELECT 1 /* second */",
    ),
    (
        "SELECT 'a--b'",
        "SELECT 'ab'",
    ),
    (
        "SELECT 'a/*b*/'",
        "SELECT 'ab'",
    ),
    (
        "SELECT 1 -- comment\nFROM t",
        "SELECT 1 -- comment FROM t",
    ),
))
def test_security_relevant_changes(first, second):
    assert canonical_sql(first) != canonical_sql(second)


@pytest.mark.parametrize("sql", (
    None,
    123,
    "",
    "   ",
    "SELECT 'unterminated",
    'SELECT "unterminated',
    "SELECT [unterminated",
    "SELECT `unterminated",
    "SELECT " + chr(0),
    "SELECT @unsupported",
))
def test_invalid_sql_rejected(sql):
    with pytest.raises(SchemaVerificationError):
        canonical_sql(sql)


def test_independent_schema_formatting():
    first = sqlite3.connect(":memory:")
    second = sqlite3.connect(":memory:")

    try:
        for c in (first, second):
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("BEGIN IMMEDIATE")

        first.execute(
            "CREATE TABLE example("
            "id INTEGER PRIMARY KEY,"
            "value TEXT CHECK(value<>'a  b'))"
        )

        second.execute(
            "CREATE TABLE example (\n"
            "    id INTEGER PRIMARY KEY,\n"
            "    value TEXT CHECK ( value <> 'a  b' )\n"
            ")"
        )

        first.execute(
            "CREATE TRIGGER protect_example "
            "BEFORE DELETE ON example "
            "BEGIN SELECT RAISE(ABORT,'Denied'); END"
        )

        second.execute(
            "CREATE TRIGGER protect_example\n"
            "BEFORE DELETE ON example\n"
            "BEGIN\n"
            " SELECT RAISE ( ABORT , 'Denied' );\n"
            "END"
        )

        assert (
            schema_inventory(first)
            == schema_inventory(second)
        )

        assert (
            schema_fingerprint(first)
            == schema_fingerprint(second)
        )

        trusted = schema_fingerprint(first)

        assert verify_schema_fingerprint(
            second, trusted
        ) is True

        second.execute(
            "DROP TRIGGER protect_example"
        )

        second.execute(
            "CREATE TRIGGER protect_example "
            "BEFORE DELETE ON example "
            "BEGIN SELECT RAISE(ABORT,'Allow'); END"
        )

        with pytest.raises(SchemaVerificationError):
            verify_schema_fingerprint(
                second, trusted
            )

    finally:
        first.close()
        second.close()


@pytest.fixture
def trusted_schema(db):
    c = db[0]

    assert verify_permission_references(c) is True

    assert c.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]

    assert not c.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()

    # Temporary test baseline only.
    # Not a production V5 trusted reference.
    return schema_fingerprint(c)


def test_integrated_schema(db, trusted_schema):
    c = db[0]

    assert len(trusted_schema) == 64

    assert verify_schema_fingerprint(
        c, trusted_schema
    ) is True

    counts = {}

    for row in schema_inventory(c):
        counts[row[0]] = counts.get(row[0], 0) + 1

    assert counts == {
        "table": 21,
        "index": 26,
        "trigger": 66,
    }


@pytest.mark.parametrize("trigger", (
    "individual_permissions_v2_target_integrity",
    "department_permissions_target_integrity",
    "records_attributes_immutable",
    "records_identity_insert_guard",
    "records_branch_delete_guard",
    "users_identity_update_guard",
    "individual_v2_no_update",
    "individual_v2_no_delete",
    "department_permissions_immutable",
    "department_permissions_no_delete",
    "individual_permissions_v2_branch_bindings_no_update",
    "department_permissions_branch_bindings_no_delete",
    "individual_permission_revocations_no_delete",
    "department_permission_revocations_no_update",
    "record_identity_registry_no_replace",
    "user_identity_registry_no_replace",
))
@pytest.mark.parametrize("replace", (False, True))
def test_trigger_tampering(
    db, trusted_schema, trigger, replace
):
    c = db[0]

    row = c.execute(
        "SELECT tbl_name FROM main.sqlite_master "
        "WHERE type='trigger' AND name=?",
        (trigger,),
    ).fetchone()

    assert row is not None

    c.execute(f'DROP TRIGGER "{trigger}"')

    if replace:
        c.execute(f'''
            CREATE TRIGGER "{trigger}"
            BEFORE INSERT ON "{row[0]}"
            BEGIN SELECT 1; END
        ''')

    with pytest.raises(SchemaVerificationError):
        verify_schema_fingerprint(
            c, trusted_schema
        )


@pytest.mark.parametrize("statement", (
    "CREATE TABLE unexpected_table(id INTEGER)",
    "CREATE INDEX unexpected_index ON records(code)",
    "CREATE VIEW unexpected_view AS SELECT id FROM records",
    "ALTER TABLE records ADD COLUMN unexpected_column TEXT",
    "DROP INDEX idx_individual_v2_user",
    "DROP INDEX idx_department_permissions_department",
    "DROP INDEX idx_users_department_id",
    "DROP INDEX idx_audit_action",
))
def test_schema_changes(db, trusted_schema, statement):
    c = db[0]
    c.execute(statement)

    with pytest.raises(SchemaVerificationError):
        verify_schema_fingerprint(
            c, trusted_schema
        )


@pytest.mark.parametrize("expected", (
    None,
    123,
    "",
    "a" * 63,
    "a" * 65,
    "A" * 64,
    "g" * 64,
    b"a" * 64,
    " " + "a" * 64,
    "a" * 64 + " ",
))
def test_invalid_reference(db, expected):
    with pytest.raises(SchemaVerificationError):
        verify_schema_fingerprint(db[0], expected)


def test_wrong_reference(db):
    with pytest.raises(SchemaVerificationError):
        verify_schema_fingerprint(
            db[0], "0" * 64
        )


def test_schema_rollback(db, trusted_schema):
    c = db[0]

    c.execute("SAVEPOINT schema_probe")

    c.execute(
        "DROP TRIGGER records_attributes_immutable"
    )

    with pytest.raises(SchemaVerificationError):
        verify_schema_fingerprint(
            c, trusted_schema
        )

    c.execute("ROLLBACK TO schema_probe")
    c.execute("RELEASE schema_probe")

    assert verify_schema_fingerprint(
        c, trusted_schema
    ) is True


def test_data_change(db, trusted_schema):
    c = db[0]

    c.execute(
        "UPDATE records SET title='New title' "
        "WHERE id=2"
    )

    c.execute(
        "INSERT INTO records(code,kind) "
        "VALUES ('ROOT-A','topic')"
    )

    assert verify_schema_fingerprint(
        c, trusted_schema
    ) is True


def test_read_only_verification(db, trusted_schema):
    c = db[0]
    before = c.total_changes

    for _ in range(5):
        assert verify_schema_fingerprint(
            c, trusted_schema
        ) is True

    assert c.total_changes == before


def test_transaction_required(db, trusted_schema):
    c = db[0]
    c.commit()

    with pytest.raises(SchemaVerificationError):
        verify_schema_fingerprint(
            c, trusted_schema
        )


def test_foreign_keys_required(db, trusted_schema):
    c = db[0]
    c.commit()

    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN IMMEDIATE")

    with pytest.raises(SchemaVerificationError):
        verify_schema_fingerprint(
            c, trusted_schema
        )


def test_reference_integrity_compatible(
    db, trusted_schema
):
    c = db[0]

    assert verify_schema_fingerprint(
        c, trusted_schema
    ) is True

    assert verify_permission_references(c) is True
