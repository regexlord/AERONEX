import pytest

from backend.database.provider import sqlite3

from backend.permissions.record_identity import (
    install_record_identity_protection,
    record_identity_state,
    verify_record_identity_registry,
)

from backend.permissions.branch_attributes import (
    install_branch_attribute_protection,
)

from backend.documents.record_creation import (
    RecordCreationError,
    create_manual_record,
    create_uploaded_record,
    create_seed_topics,
)


pytestmark = pytest.mark.security


@pytest.fixture(params=[0, 1])
def database(request):

    c = sqlite3.connect(":memory:")

    c.row_factory = sqlite3.Row

    c.execute("PRAGMA foreign_keys=ON")

    c.execute(
        "PRAGMA recursive_triggers="
        + str(request.param)
    )

    c.execute("BEGIN IMMEDIATE")

    c.execute(
        "CREATE TABLE records("
        "id INTEGER PRIMARY KEY,"
        "code TEXT,title TEXT,kind TEXT,"
        "platform TEXT,part TEXT,"
        "restricted INTEGER,"
        "filename TEXT,stored TEXT)"
    )

    install_record_identity_protection(c)
    install_branch_attribute_protection(c)

    c.commit()
    c.execute("BEGIN IMMEDIATE")

    try:
        yield c
    finally:
        if c.in_transaction:
            c.rollback()
        c.close()


def seed(c):

    return create_seed_topics(
        c,
        (
            ("ROOT", "Root"),
            ("ROOT-01", "Aircraft"),
            ("ROOT-01-01", "Component"),
        ),
    )


def state(c):

    return (
        tuple(
            tuple(row)
            for row in c.execute(
                "SELECT * FROM records ORDER BY id"
            )
        ),
        tuple(
            row[0]
            for row in c.execute(
                "SELECT record_id "
                "FROM record_identity_registry "
                "ORDER BY record_id"
            )
        ),
    )


def test_seed_topics(database):

    assert seed(database) == (1, 2, 3)

    rows = database.execute(
        "SELECT code,kind,restricted,filename,stored "
        "FROM records ORDER BY id"
    ).fetchall()

    assert [tuple(row) for row in rows] == [
        ("ROOT", "topic", 0, None, None),
        ("ROOT-01", "topic", 0, None, None),
        ("ROOT-01-01", "topic", 0, None, None),
    ]


@pytest.mark.parametrize(
    "kind",
    [
        "document",
        "catalog",
        "image",
        "aircraft",
        "component",
    ],
)
def test_manual_record(database, kind):

    seed(database)

    record_id = create_manual_record(
        database,
        code="ROOT-01",
        title="Manual record",
        kind=kind,
        platform="Aircraft",
        part="Engine",
        restricted=True,
    )

    assert record_id == 4

    row = database.execute(
        "SELECT * FROM records WHERE id=?",
        (record_id,),
    ).fetchone()

    assert tuple(row) == (
        4,
        "ROOT-01",
        "Manual record",
        kind,
        "Aircraft",
        "Engine",
        1,
        None,
        None,
    )


@pytest.mark.parametrize(
    "filename",
    [
        "manual.pdf",
        "diagram.png",
        "document.xml",
        "technical data.docx",
        "teknik_?izim.pdf",
    ],
)
def test_uploaded_record(database, filename):

    seed(database)

    record_id = create_uploaded_record(
        database,
        code="ROOT-01",
        title="Uploaded record",
        kind="document",
        filename=filename,
        stored="abc123.pdf",
        platform="Aircraft",
        part="Engine",
        restricted=1,
    )

    assert record_id == 4

    row = database.execute(
        "SELECT * FROM records WHERE id=?",
        (record_id,),
    ).fetchone()

    assert tuple(row) == (
        4,
        "ROOT-01",
        "Uploaded record",
        "document",
        "Aircraft",
        "Engine",
        1,
        filename,
        "abc123.pdf",
    )


def test_mixed_creation_paths(database):

    assert seed(database) == (1, 2, 3)

    manual_id = create_manual_record(
        database,
        code="ROOT",
        title="Manual",
        kind="document",
    )

    uploaded_id = create_uploaded_record(
        database,
        code="ROOT",
        title="Upload",
        kind="image",
        filename="image.png",
        stored="abc.png",
    )

    assert (manual_id, uploaded_id) == (4, 5)

    database.execute(
        "DELETE FROM records WHERE id=5"
    )

    assert create_seed_topics(
        database,
        (("SECOND", "Second"),),
    ) == (6,)

    assert record_identity_state(
        database, 5
    ) == "RETIRED"


@pytest.mark.parametrize(
    "topics",
    [
        (
            ("ROOT", "Root"),
            ("ROOT", "Duplicate"),
        ),
        (
            ("ROOT", "Root"),
            ("MISSING-01", "Missing ancestor"),
        ),
        (
            ("ROOT", "Root"),
            ("ROOT-01", ""),
        ),
        (
            ("ROOT", "Root"),
            ("INVALID",),
        ),
    ],
)
def test_seed_atomic_rollback(database, topics):

    before = state(database)

    with pytest.raises(
        (RecordCreationError, sqlite3.IntegrityError)
    ):

        create_seed_topics(database, topics)

    assert state(database) == before

    assert seed(database) == (1, 2, 3)


def test_seed_generator_failure(database):

    def broken():

        yield ("ROOT", "Root")

        raise RuntimeError("Generator failure")

    before = state(database)

    with pytest.raises(
        RuntimeError,
        match="Generator failure",
    ):

        create_seed_topics(database, broken())

    assert state(database) == before


def test_empty_seed(database):

    before = state(database)

    assert create_seed_topics(database, ()) == ()

    assert state(database) == before


@pytest.mark.parametrize(
    "field,value",
    [
        ("code", ""),
        ("code", None),
        ("title", ""),
        ("title", "   "),
        ("title", 123),
        ("title", "bad\x00title"),
        ("kind", "invalid"),
        ("platform", None),
        ("part", 123),
        ("restricted", -1),
        ("restricted", 2),
        ("restricted", "1"),
        ("restricted", 1.0),
    ],
)
def test_invalid_manual_fields(
    database, field, value
):

    seed(database)

    before = state(database)

    values = {
        "code": "ROOT",
        "title": "Manual",
        "kind": "document",
    }

    values[field] = value

    with pytest.raises(RecordCreationError):

        create_manual_record(
            database, **values
        )

    assert state(database) == before


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        " ",
        ".",
        "..",
        "../manual.pdf",
        "..\\manual.pdf",
        "C:\\manual.pdf",
        "/manual.pdf",
        "bad\x00name.pdf",
        "bad\nname.pdf",
        123,
    ],
)
@pytest.mark.parametrize(
    "field",
    ["filename", "stored"],
)
def test_invalid_file_metadata(
    database, field, value
):

    seed(database)

    before = state(database)

    values = {
        "code": "ROOT",
        "title": "Upload",
        "kind": "document",
        "filename": "manual.pdf",
        "stored": "abc.pdf",
    }

    values[field] = value

    with pytest.raises(RecordCreationError):

        create_uploaded_record(
            database, **values
        )

    assert state(database) == before


@pytest.mark.parametrize(
    "code",
    [
        "MISSING",
        "ROOT-99",
        "root",
        "ROOT--01",
    ],
)
def test_invalid_hierarchy(database, code):

    seed(database)

    before = state(database)

    with pytest.raises(sqlite3.IntegrityError):

        create_manual_record(
            database,
            code=code,
            title="Invalid hierarchy",
            kind="document",
        )

    assert state(database) == before


def test_upload_hierarchy_failure(database):

    seed(database)

    before = state(database)

    with pytest.raises(sqlite3.IntegrityError):

        create_uploaded_record(
            database,
            code="MISSING",
            title="Upload",
            kind="document",
            filename="manual.pdf",
            stored="abc.pdf",
        )

    assert state(database) == before


def test_caller_rollback(database):

    before = state(database)

    seed(database)

    create_manual_record(
        database,
        code="ROOT",
        title="Manual",
        kind="document",
    )

    create_uploaded_record(
        database,
        code="ROOT",
        title="Upload",
        kind="document",
        filename="manual.pdf",
        stored="abc.pdf",
    )

    database.rollback()
    database.execute("BEGIN IMMEDIATE")

    assert state(database) == before

    assert seed(database) == (1, 2, 3)


def test_retired_branch_recreation(database):

    assert create_seed_topics(
        database,
        (("ROOT", "Original"),),
    ) == (1,)

    database.execute(
        "DELETE FROM records WHERE id=1"
    )

    assert create_seed_topics(
        database,
        (("ROOT", "Recreated"),),
    ) == (2,)

    assert record_identity_state(
        database, 1
    ) == "RETIRED"

    assert record_identity_state(
        database, 2
    ) == "ACTIVE"


def test_no_transaction(database):

    database.commit()

    with pytest.raises(Exception):

        create_seed_topics(
            database,
            (("ROOT", "Root"),),
        )


def test_integrity(database):

    seed(database)

    assert verify_record_identity_registry(
        database
    )

    assert database.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0] == "ok"

    assert database.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
