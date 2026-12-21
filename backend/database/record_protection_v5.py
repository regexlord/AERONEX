from __future__ import annotations

from types import MappingProxyType


class RecordProtectionError(RuntimeError):
    pass


PROTECTED_TABLES = MappingProxyType({
    "audit_logs": "event_id",
    "s1000d_validation": "id",
})


def trigger_definitions():

    definitions = {}

    for table, identity in PROTECTED_TABLES.items():

        prefix = "ax_v5_" + table

        definitions[prefix + "_no_update"] = (
            f"CREATE TRIGGER main.{prefix}_no_update "
            f"BEFORE UPDATE ON {table} "
            "BEGIN "
            "SELECT RAISE(ABORT, "
            "'Protected history cannot be modified'); "
            "END"
        )

        definitions[prefix + "_no_delete"] = (
            f"CREATE TRIGGER main.{prefix}_no_delete "
            f"BEFORE DELETE ON {table} "
            "BEGIN "
            "SELECT RAISE(ABORT, "
            "'Protected history cannot be deleted'); "
            "END"
        )

        definitions[prefix + "_no_replace"] = (
            f"CREATE TRIGGER main.{prefix}_no_replace "
            f"BEFORE INSERT ON {table} "
            "WHEN EXISTS ("
            f"SELECT 1 FROM {table} "
            f"WHERE {identity}=NEW.{identity} "
            "OR rowid=NEW.rowid"
            ") "
            "BEGIN "
            "SELECT RAISE(ABORT, "
            "'Protected history cannot be replaced'); "
            "END"
        )

    return definitions


def normalized_sql(value):

    return " ".join(
        value.replace(
            "CREATE TRIGGER main.",
            "CREATE TRIGGER ",
            1
        ).split()
    )


def verify_table_contract(connection):

    for table, identity in PROTECTED_TABLES.items():

        entry = connection.execute(
            "SELECT type FROM main.sqlite_schema "
            "WHERE name=?",
            (table,)
        ).fetchone()

        if entry is None or entry[0] != "table":
            raise RecordProtectionError(
                "Required protected table unavailable"
            )

        columns = connection.execute(
            f"PRAGMA main.table_info({table})"
        ).fetchall()

        primary = [
            row for row in columns
            if row[5] != 0
        ]

        if (
            len(primary) != 1
            or primary[0][1] != identity
            or primary[0][2].upper() != "TEXT"
            or primary[0][3] != 1
        ):
            raise RecordProtectionError(
                "Protected identity contract mismatch"
            )

        # Reject additional unique constraints until their
        # replacement semantics have been explicitly reviewed.

        indexes = connection.execute(
            f"PRAGMA main.index_list({table})"
        ).fetchall()

        if any(
            row[2] and row[3] != "pk"
            for row in indexes
        ):
            raise RecordProtectionError(
                "Unexpected protected unique constraint"
            )


def verify_record_protection(connection):

    verify_table_contract(connection)

    for name, expected in trigger_definitions().items():

        row = connection.execute(
            "SELECT sql FROM main.sqlite_schema "
            "WHERE type='trigger' AND name=?",
            (name,)
        ).fetchone()

        if (
            row is None
            or normalized_sql(row[0])
            != normalized_sql(expected)
        ):
            raise RecordProtectionError(
                "Protection trigger integrity mismatch"
            )

    return True


def install_record_protection(connection):

    # The caller owns the outer migration transaction.
    # No commit, rollback of the outer transaction,
    # or user_version change is performed here.

    if not connection.in_transaction:
        raise RecordProtectionError(
            "Active migration transaction required"
        )

    connection.execute(
        "SAVEPOINT ax_v5_record_protection"
    )

    try:

        verify_table_contract(connection)

        for name, sql in trigger_definitions().items():

            row = connection.execute(
                "SELECT sql FROM main.sqlite_schema "
                "WHERE type='trigger' AND name=?",
                (name,)
            ).fetchone()

            if row is None:
                connection.execute(sql)

            elif normalized_sql(row[0]) != normalized_sql(sql):

                raise RecordProtectionError(
                    "Conflicting protection trigger"
                )

        verify_record_protection(connection)

        connection.execute(
            "RELEASE ax_v5_record_protection"
        )

    except BaseException:

        connection.execute(
            "ROLLBACK TO ax_v5_record_protection"
        )

        connection.execute(
            "RELEASE ax_v5_record_protection"
        )

        raise
