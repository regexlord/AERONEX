"""Controlled database index management."""

from dataclasses import dataclass

from backend.database.transactions import write_transaction


INDEX_POLICY_VERSION = "1.0.0"


class IndexManagementError(RuntimeError):
    """Index management operation failed."""


class IndexDefinitionError(IndexManagementError):
    """An existing index has an unexpected definition."""


@dataclass(frozen=True)
class IndexDefinition:
    name: str
    table: str
    expression: str

    @property
    def sql(self):
        return (
            "CREATE INDEX "
            + self.name
            + " ON "
            + self.table
            + "("
            + self.expression
            + ")"
        )


INDEX_DEFINITIONS = (
    IndexDefinition(
        "idx_records_code",
        "records",
        "code"
    ),
    IndexDefinition(
        "idx_records_upper_code_kind",
        "records",
        "UPPER(code),kind"
    ),
    IndexDefinition(
        "idx_records_kind_code",
        "records",
        "kind,code"
    ),
    IndexDefinition(
        "idx_records_upper_code_nocase",
        "records",
        "UPPER(code) COLLATE NOCASE"
    ),
    IndexDefinition(
        "idx_users_lower_name",
        "users",
        "LOWER(name)"
    ),
    IndexDefinition(
        "idx_permissions_scope_target",
        "user_permissions",
        "scope,target"
    ),
    IndexDefinition(
        "idx_permissions_granted_by",
        "user_permissions",
        "granted_by"
    ),
    IndexDefinition(
        "idx_publication_items_revision",
        "s1000d_publication_items",
        "revision_id"
    ),
)


def get_index_definitions():
    """Return the immutable managed index definitions."""

    return INDEX_DEFINITIONS


def inspect_indexes(connection):
    """Inspect managed indexes without modifying the database."""

    existing = {
        row[0]: (row[1], row[2])
        for row in connection.execute(
            "SELECT name,tbl_name,sql "
            "FROM main.sqlite_master "
            "WHERE type='index'"
        )
    }

    items = []

    for definition in INDEX_DEFINITIONS:

        actual = existing.get(definition.name)

        if actual is None:
            status = "MISSING"

        elif (
            actual[0] == definition.table
            and actual[1] == definition.sql
        ):
            status = "PRESENT"

        else:
            status = "MISMATCH"

        items.append({
            "name": definition.name,
            "table": definition.table,
            "expected_sql": definition.sql,
            "actual_sql": (
                actual[1]
                if actual is not None
                else None
            ),
            "status": status,
        })

    return items


def get_index_status(connection):
    """Return managed index inventory and readiness."""

    items = inspect_indexes(connection)

    present = sum(
        item["status"] == "PRESENT"
        for item in items
    )

    missing = sum(
        item["status"] == "MISSING"
        for item in items
    )

    mismatched = sum(
        item["status"] == "MISMATCH"
        for item in items
    )

    return {
        "policy_version": INDEX_POLICY_VERSION,
        "expected": len(items),
        "present": present,
        "missing": missing,
        "mismatched": mismatched,
        "ready": (
            missing == 0
            and mismatched == 0
        ),
        "indexes": items,
    }


def require_indexes(connection):
    """Reject incomplete or unexpected managed index schemas."""

    status = get_index_status(connection)

    if not status["ready"]:
        raise IndexManagementError(
            "Managed index schema is incomplete "
            "or contains unexpected definitions"
        )

    return status


def ensure_indexes(connection):
    """Create missing managed indexes in an active transaction.

    The caller owns the transaction and its final commit.
    Existing conflicting definitions are never replaced.
    """

    if not connection.in_transaction:
        raise IndexManagementError(
            "Index creation requires an active transaction"
        )

    items = inspect_indexes(connection)

    mismatched = [
        item["name"]
        for item in items
        if item["status"] == "MISMATCH"
    ]

    if mismatched:
        raise IndexDefinitionError(
            "Unexpected index definitions: "
            + ", ".join(mismatched)
        )

    created = []

    for definition, item in zip(
        INDEX_DEFINITIONS,
        items
    ):
        if item["status"] == "MISSING":
            connection.execute(definition.sql)
            created.append(definition.name)

    require_indexes(connection)

    return tuple(created)


def install_indexes(connection):
    """Install managed indexes using an owned transaction boundary."""

    with write_transaction(connection):
        created = ensure_indexes(connection)

    return created
