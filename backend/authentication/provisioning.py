
"""Atomic first-installation provisioning for AERONEX."""

import secrets

from fastapi import HTTPException

from backend.authentication.passwords import (
    DISABLED_DIGEST,
    prepare_new_credentials
)

from backend.database.transactions import write_transaction


PROVISIONING_VERSION = "2.0.0"

ACCOUNT_GROUPS = (
    ("admin", "01", 20),
    ("viewer", "02", 500),
    ("limited", "03", 200)
)

DEMO_TOPICS = (
    ("DEMO", "Example platform"),
    ("DEMO-01", "Electrical systems"),
    ("DEMO-01-20", "Power distribution"),
    ("DEMO-01-20-0A", "Control unit"),
    ("DEMO-01-30", "Wiring"),
    ("DEMO-02", "Mechanical systems"),
    ("DEMO-03", "Avionics")
)


class ProvisioningError(RuntimeError):
    """Startup provisioning cannot safely continue."""


def read_marker(connection, key):

    row = connection.execute(
        "SELECT value FROM settings WHERE key=?",
        (key,)
    ).fetchone()

    if row is None:
        return False

    if row[0] != "1":
        raise ProvisioningError(
            "Invalid installation marker: " + key
        )

    return True


def active_admin_exists(connection):

    rows = connection.execute(
        "SELECT salt,digest FROM users "
        "WHERE role='01' AND digest!='!disabled'"
    ).fetchall()

    for row in rows:

        salt, digest = row

        if not isinstance(salt, str):
            continue

        if not isinstance(digest, str):
            continue

        if len(salt) != 32 or len(digest) != 64:
            continue

        try:

            salt_bytes = bytes.fromhex(salt)
            digest_bytes = bytes.fromhex(digest)

        except ValueError:

            continue

        if (
            len(salt_bytes) == 16
            and len(digest_bytes) == 32
            and digest == digest.lower()
        ):
            return True

    return False


def seed_disabled_accounts(connection):

    for prefix, role, count in ACCOUNT_GROUPS:

        for number in range(1, count + 1):

            name = f"{prefix}{number:03d}"

            existing = connection.execute(
                "SELECT 1 FROM users WHERE LOWER(name)=?",
                (name,)
            ).fetchone()

            if existing is not None:
                continue

            connection.execute(
                "INSERT INTO users(name,role,salt,digest) "
                "VALUES(?,?,?,?)",
                (
                    name,
                    role,
                    secrets.token_hex(16),
                    DISABLED_DIGEST
                )
            )


def seed_demo_tree(connection):

    if read_marker(connection, "tree_demo_v012"):
        return

    existing = connection.execute(
        "SELECT 1 FROM records LIMIT 1"
    ).fetchone()

    if existing is None:

        for code, title in DEMO_TOPICS:

            connection.execute(
                "INSERT INTO records("
                "code,title,kind,platform,part,restricted"
                ") VALUES(?,?,'topic','','',0)",
                (code, title)
            )

    connection.execute(
        "INSERT INTO settings(key,value) VALUES(?,?)",
        ("tree_demo_v012", "1")
    )


def provision_installation(
    connection,
    initial_password=None
):
    """Provision once, preserving all existing account identities."""

    with write_transaction(connection):

        completed = read_marker(
            connection,
            "provisioned"
        )

        # Validate both markers before changing any data.
        read_marker(connection, "tree_demo_v012")

        active_admin = active_admin_exists(connection)

        if completed:

            if not active_admin:

                raise ProvisioningError(
                    "No valid active administrator. "
                    "Authorized recovery is required."
                )

            seed_demo_tree(connection)

            return "already_provisioned"

        existing_users = connection.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        credentials = None

        if not active_admin:

            if existing_users:

                raise ProvisioningError(
                    "Existing installation has no valid "
                    "active administrator. "
                    "Authorized recovery is required."
                )

            try:

                credentials = prepare_new_credentials(
                    initial_password
                )

            except HTTPException:

                raise ProvisioningError(
                    "First installation requires "
                    "AERONEX_ADMIN_PASSWORD satisfying "
                    "the central password policy."
                ) from None

        seed_disabled_accounts(connection)

        if credentials is not None:

            salt, digest = credentials

            cursor = connection.execute(
                "UPDATE users SET salt=?,digest=? "
                "WHERE name=? AND role=? AND digest=?",
                (
                    salt,
                    digest,
                    "admin001",
                    "01",
                    DISABLED_DIGEST
                )
            )

            if cursor.rowcount != 1:

                raise ProvisioningError(
                    "Initial administrator activation failed"
                )

        if not active_admin_exists(connection):

            raise ProvisioningError(
                "Administrator invariant failed"
            )

        connection.execute(
            "INSERT INTO settings(key,value) VALUES(?,?)",
            ("provisioned", "1")
        )

        seed_demo_tree(connection)

        return "provisioned"
