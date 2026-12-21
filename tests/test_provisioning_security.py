
import pytest

from backend.authentication import provisioning as engine

from backend.authentication.passwords import digest

pytestmark = pytest.mark.security

PASSWORD = "SyntheticProvisioningPassword123!"


@pytest.fixture
def fresh_installation(isolated_connection):

    connection = isolated_connection

    connection.execute("DELETE FROM users")
    connection.execute("DELETE FROM records")
    connection.execute("DELETE FROM settings")

    connection.commit()

    return connection


def snapshot(connection):

    return tuple(connection.iterdump()) if hasattr(
        connection, "iterdump"
    ) else tuple(
        tuple(row)
        for table in ("users", "settings", "records")
        for row in connection.execute(
            "SELECT * FROM " + table + " ORDER BY rowid"
        )
    )


@pytest.mark.parametrize(
    "password",
    [None, "", "x" * 12, "x" * 14, "x" * 129]
)
def test_invalid_initial_password(
    fresh_installation, password
):

    connection = fresh_installation

    before = snapshot(connection)

    with pytest.raises(engine.ProvisioningError):

        engine.provision_installation(
            connection, password
        )

    assert snapshot(connection) == before
    assert not connection.in_transaction


@pytest.mark.parametrize("length", [15, 128])
def test_password_policy_boundaries(
    fresh_installation, length
):

    connection = fresh_installation

    password = "x" * length

    assert engine.provision_installation(
        connection, password
    ) == "provisioned"

    row = connection.execute(
        "SELECT salt,digest FROM users "
        "WHERE name='admin001'"
    ).fetchone()

    assert row["digest"] == digest(
        password, row["salt"]
    )


def test_fresh_provisioning(fresh_installation):

    connection = fresh_installation

    assert engine.provision_installation(
        connection, PASSWORD
    ) == "provisioned"

    counts = dict(
        connection.execute(
            "SELECT role,COUNT(*) FROM users "
            "GROUP BY role"
        ).fetchall()
    )

    assert counts == {
        "01": 20,
        "02": 500,
        "03": 200
    }

    assert connection.execute(
        "SELECT COUNT(*) FROM users "
        "WHERE digest!='!disabled'"
    ).fetchone()[0] == 1

    assert connection.execute(
        "SELECT COUNT(DISTINCT user_id) FROM users"
    ).fetchone()[0] == 720

    assert connection.execute(
        "SELECT COUNT(*) FROM records"
    ).fetchone()[0] == 7

    assert engine.read_marker(
        connection, "provisioned"
    )

    assert engine.read_marker(
        connection, "tree_demo_v012"
    )


def test_provisioning_idempotent(fresh_installation):

    connection = fresh_installation

    engine.provision_installation(
        connection, PASSWORD
    )

    before = snapshot(connection)

    assert engine.provision_installation(
        connection, "IgnoredReplacementPassword123!"
    ) == "already_provisioned"

    assert snapshot(connection) == before


def test_existing_administrator_preserved(
    isolated_connection
):

    connection = isolated_connection

    connection.execute(
        "DELETE FROM settings WHERE key='provisioned'"
    )

    connection.commit()

    before = tuple(connection.execute(
        "SELECT * FROM users WHERE name='testadmin'"
    ).fetchone())

    assert engine.provision_installation(
        connection
    ) == "provisioned"

    after = tuple(connection.execute(
        "SELECT * FROM users WHERE name='testadmin'"
    ).fetchone())

    assert after == before


@pytest.mark.parametrize(
    "marker",
    ["provisioned", "tree_demo_v012"]
)
@pytest.mark.parametrize(
    "value",
    ["0", "", "invalid", None]
)
def test_invalid_installation_marker(
    isolated_connection, marker, value
):

    connection = isolated_connection

    connection.execute(
        "UPDATE settings SET value=? WHERE key=?",
        (value, marker)
    )

    connection.commit()

    before = snapshot(connection)

    with pytest.raises(engine.ProvisioningError):

        engine.provision_installation(
            connection, PASSWORD
        )

    assert snapshot(connection) == before


@pytest.mark.parametrize(
    "completed", [True, False]
)
def test_missing_active_admin_fails_closed(
    isolated_connection, completed
):

    connection = isolated_connection

    connection.execute(
        "UPDATE users SET digest='!disabled' "
        "WHERE role='01'"
    )

    if not completed:

        connection.execute(
            "DELETE FROM settings "
            "WHERE key='provisioned'"
        )

    connection.commit()

    before = snapshot(connection)

    with pytest.raises(engine.ProvisioningError):

        engine.provision_installation(
            connection, PASSWORD
        )

    assert snapshot(connection) == before


def test_provisioning_rollback(
    fresh_installation, monkeypatch
):

    connection = fresh_installation

    before = snapshot(connection)

    original = engine.seed_demo_tree

    def failing_seed(active):

        original(active)

        raise RuntimeError(
            "Synthetic provisioning failure"
        )

    monkeypatch.setattr(
        engine, "seed_demo_tree", failing_seed
    )

    with pytest.raises(
        RuntimeError,
        match="Synthetic provisioning failure"
    ):

        engine.provision_installation(
            connection, PASSWORD
        )

    assert snapshot(connection) == before

    assert not connection.in_transaction


def test_existing_records_preserved(
    fresh_installation
):

    connection = fresh_installation

    connection.execute(
        "INSERT INTO records(code,title,kind) "
        "VALUES('EXISTING','Existing document','document')"
    )

    connection.commit()

    before = [
        tuple(row)
        for row in connection.execute(
            "SELECT * FROM records"
        )
    ]

    engine.provision_installation(
        connection, PASSWORD
    )

    after = [
        tuple(row)
        for row in connection.execute(
            "SELECT * FROM records"
        )
    ]

    assert after == before
