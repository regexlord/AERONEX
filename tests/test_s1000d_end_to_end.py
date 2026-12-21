
import hashlib

import pytest

from contextlib import closing

from backend.database.db import db

from backend.permissions.api_policy import (
    API_POLICIES,
    verify_route_inventory,
)

from backend.permissions.effective_route_binding import (
    iter_effective_routes,
)

from test_s1000d_central_integration import (
    environment,
    login,
)


XML = b"<dmodule><content/></dmodule>"
CHECKSUM = hashlib.sha256(XML).hexdigest()

MODULE = "package3g-module"
REVISION = "package3g-revision"

MODULE_PATH = "/api/s1000d/modules"

REVISION_LIST = (
    MODULE_PATH + "/" + MODULE + "/revisions"
)

METADATA_PATH = (
    "/api/s1000d/revisions/" + REVISION
)

XML_PATH = METADATA_PATH + "/xml"

PATHS = (
    MODULE_PATH,
    REVISION_LIST,
    METADATA_PATH,
    XML_PATH,
)


@pytest.fixture
def seeded(environment):

    api, client = environment

    with closing(db(api["database"])) as connection:

        module_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(s1000d_modules)"
            )
        }

        revision_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(s1000d_revisions)"
            )
        }

        required_modules = {
            "id", "dmc", "created_at"
        }

        required_revisions = {
            "id", "module_id", "issue_number",
            "in_work", "language", "country",
            "title", "checksum", "status",
            "created_at", "xml_content",
        }

        assert required_modules <= module_columns, (
            "Production module schema differs"
        )

        assert required_revisions <= revision_columns, (
            "Production revision schema differs"
        )

        connection.execute(
            """
            INSERT INTO s1000d_modules
                (id, dmc, created_at)
            VALUES (?, ?, ?)
            """,
            (
                MODULE,
                "DMC-PACKAGE3G-SYNTHETIC",
                "2026-12-10T00:00:00Z",
            ),
        )

        connection.execute(
            """
            INSERT INTO s1000d_revisions
                (
                    id, module_id, issue_number,
                    in_work, language, country,
                    title, checksum, status,
                    created_at, xml_content
                )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                REVISION,
                MODULE,
                "001",
                "00",
                "en",
                "US",
                "Package 3G synthetic module",
                CHECKSUM,
                "draft",
                "2026-12-10T00:00:00Z",
                XML,
            ),
        )

        connection.commit()

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []

    yield api, client


def test_complete_api_inventory(environment):

    import main

    from test_api_policy import (
        ACTIVE_ROUTE_KEYS,
        CANDIDATE_ROUTE_KEYS,
    )

    secure_files = frozenset({
        ("GET", "/api/secure-files/{record_id}/preview"),
        ("GET", "/api/secure-files/{record_id}/download"),
    })

    registry = frozenset(API_POLICIES)

    assert len(registry) == 76
    assert len(ACTIVE_ROUTE_KEYS) == 76
    assert len(CANDIDATE_ROUTE_KEYS) == 0

    assert CANDIDATE_ROUTE_KEYS == frozenset()
    assert len(secure_files) == 2
    assert secure_files <= ACTIVE_ROUTE_KEYS

    assert ACTIVE_ROUTE_KEYS.isdisjoint(
        CANDIDATE_ROUTE_KEYS
    )

    assert (
        ACTIVE_ROUTE_KEYS | CANDIDATE_ROUTE_KEYS
    ) == registry

    actual = [
        (method, path)
        for _, path, methods
        in iter_effective_routes(main.app)
        for method in sorted(methods)
    ]

    assert len(actual) == 76
    assert len(actual) == len(set(actual))

    assert frozenset(actual) == ACTIVE_ROUTE_KEYS

    assert registry - set(actual) == CANDIDATE_ROUTE_KEYS

    assert CANDIDATE_ROUTE_KEYS.isdisjoint(actual)
    assert secure_files <= frozenset(actual)

    assert verify_route_inventory(
        actual, ACTIVE_ROUTE_KEYS
    ) is True


def test_populated_module_list(seeded):

    _, client = seeded

    login(seeded, "testadmin")

    response = client.get(MODULE_PATH)

    assert response.status_code == 200

    matches = [
        item for item in response.json()
        if item["id"] == MODULE
    ]

    assert len(matches) == 1
    assert matches[0]["revision_count"] == 1

    assert response.headers[
        "cache-control"
    ] == "no-store"


def test_populated_revision_list(seeded):

    _, client = seeded

    login(seeded, "testadmin")

    response = client.get(REVISION_LIST)

    assert response.status_code == 200

    matches = [
        item for item in response.json()
        if item["id"] == REVISION
    ]

    assert len(matches) == 1


def test_populated_revision_metadata(seeded):

    _, client = seeded

    login(seeded, "testadmin")

    response = client.get(METADATA_PATH)

    assert response.status_code == 200

    metadata = response.json()

    assert metadata["module_id"] == MODULE
    assert metadata["checksum"] == CHECKSUM


def test_successful_xml_download(seeded):

    _, client = seeded

    login(seeded, "testadmin")

    response = client.get(XML_PATH)

    assert response.status_code == 200
    assert response.content == XML

    assert hashlib.sha256(
        response.content
    ).hexdigest() == CHECKSUM

    assert response.headers[
        "cache-control"
    ] == "no-store"

    assert response.headers[
        "x-content-type-options"
    ] == "nosniff"

    assert response.headers[
        "content-type"
    ].startswith("application/octet-stream")

    assert response.headers[
        "content-disposition"
    ] == 'attachment; filename="revision.xml"'


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize(
    "name", ["testviewer", "testlimited"]
)
def test_existing_resource_access_denied(
    seeded, name, path
):

    _, client = seeded

    login(seeded, name)

    response = client.get(path)

    assert response.status_code == 403
    assert XML not in response.content
    assert CHECKSUM.encode() not in response.content


def test_corrupted_xml_not_disclosed(seeded):

    api, client = seeded

    corrupted = b"corrupted-package3g-content"

    with closing(db(api["database"])) as connection:

        connection.execute(
            """
            UPDATE s1000d_revisions
            SET xml_content=?
            WHERE id=?
            """,
            (corrupted, REVISION),
        )

        connection.commit()

    login(seeded, "testadmin")

    response = client.get(XML_PATH)

    assert response.status_code == 503

    assert response.json() == {
        "detail": "Operation unavailable"
    }

    assert corrupted not in response.content


@pytest.mark.parametrize("path", PATHS)
def test_no_session_existing_resource(
    seeded, path
):

    _, client = seeded

    client.cookies.clear()

    response = client.get(path)

    assert response.status_code == 401
    assert XML not in response.content
