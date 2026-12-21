import sqlite3
import unittest

from backend.database.record_protection_v5 import (
    RecordProtectionError,
    install_record_protection,
    verify_record_protection,
    trigger_definitions,
)

TABLES = {'audit_logs': "CREATE TABLE IF NOT EXISTS audit_logs (\n                event_id TEXT PRIMARY KEY NOT NULL,\n                timestamp TEXT NOT NULL DEFAULT (\n                    strftime('%Y-%m-%dT%H:%M:%fZ','now')\n                ),\n                user_id TEXT,\n                username TEXT NOT NULL DEFAULT '',\n                role TEXT NOT NULL DEFAULT '',\n                module TEXT NOT NULL,\n                action TEXT NOT NULL,\n                target_type TEXT NOT NULL DEFAULT '',\n                target_id TEXT NOT NULL DEFAULT '',\n                old_value TEXT,\n                new_value TEXT,\n                result TEXT NOT NULL CHECK (\n                    result IN (\n                        'success',\n                        'failed',\n                        'denied'\n                    )\n                ),\n                details TEXT NOT NULL DEFAULT ''\n            )", 's1000d_validation': "CREATE TABLE IF NOT EXISTS s1000d_validation (\n    id TEXT PRIMARY KEY NOT NULL,\n    revision_id TEXT NOT NULL,\n    validation_type TEXT NOT NULL,\n    result TEXT NOT NULL\n        CHECK(result IN ('passed','failed','warning')),\n    message TEXT NOT NULL DEFAULT '',\n    validated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    FOREIGN KEY(revision_id)\n        REFERENCES s1000d_revisions(id)\n)"}


class RecordProtectionTests(unittest.TestCase):

    def setUp(self):

        self.c = sqlite3.connect(":memory:")

        self.addCleanup(self.c.close)

        self.c.execute("PRAGMA recursive_triggers=OFF")

        for sql in TABLES.values():
            self.c.execute(sql)

        self.c.execute(
            "PRAGMA user_version=4"
        )

        self.c.execute(
            "INSERT INTO audit_logs "
            "(event_id,module,action,result) "
            "VALUES ('event-1','users','TEST','success')"
        )

        self.c.execute(
            "INSERT INTO s1000d_validation "
            "(id,revision_id,validation_type,result) "
            "VALUES ('validation-1','revision-1',"
            "'xsd','passed')"
        )

        self.c.commit()

    def install(self):

        self.c.execute("BEGIN IMMEDIATE")

        install_record_protection(self.c)

        self.c.commit()

    def snapshots(self):

        return (
            self.c.execute(
                "SELECT * FROM audit_logs ORDER BY event_id"
            ).fetchall(),

            self.c.execute(
                "SELECT * FROM s1000d_validation ORDER BY id"
            ).fetchall(),
        )

    def blocked(self, sql):

        before = self.snapshots()

        with self.assertRaises(sqlite3.IntegrityError):
            self.c.execute(sql)

        self.assertEqual(
            self.snapshots(),
            before
        )

        self.c.rollback()

    def test_requires_transaction(self):

        with self.assertRaises(RecordProtectionError):
            install_record_protection(self.c)

    def test_install_preserves_history(self):

        before = self.snapshots()

        self.install()

        self.assertEqual(
            self.snapshots(),
            before
        )

    def test_six_triggers(self):

        self.install()

        self.assertEqual(
            len(trigger_definitions()),
            6
        )

        self.assertTrue(
            verify_record_protection(self.c)
        )

    def test_audit_update_blocked(self):

        self.install()

        self.blocked(
            "UPDATE audit_logs SET action='CHANGED'"
        )

    def test_audit_delete_blocked(self):

        self.install()

        self.blocked(
            "DELETE FROM audit_logs"
        )

    def test_audit_replace_blocked(self):

        self.install()

        self.blocked(
            "INSERT OR REPLACE INTO audit_logs "
            "(event_id,module,action,result) "
            "VALUES ('event-1','users','CHANGED','success')"
        )

    def test_audit_replace_alias_blocked(self):

        self.install()

        self.blocked(
            "REPLACE INTO audit_logs "
            "(event_id,module,action,result) "
            "VALUES ('event-1','users','CHANGED','success')"
        )

    def test_audit_upsert_blocked(self):

        self.install()

        self.blocked(
            "INSERT INTO audit_logs "
            "(event_id,module,action,result) "
            "VALUES ('event-1','users','CHANGED','success') "
            "ON CONFLICT(event_id) DO UPDATE "
            "SET action=excluded.action"
        )

    def test_validation_update_blocked(self):

        self.install()

        self.blocked(
            "UPDATE s1000d_validation SET result='failed'"
        )

    def test_validation_delete_blocked(self):

        self.install()

        self.blocked(
            "DELETE FROM s1000d_validation"
        )

    def test_validation_replace_blocked(self):

        self.install()

        self.blocked(
            "INSERT OR REPLACE INTO s1000d_validation "
            "(id,revision_id,validation_type,result) "
            "VALUES ('validation-1','revision-1',"
            "'xsd','failed')"
        )

    def test_validation_replace_alias_blocked(self):

        self.install()

        self.blocked(
            "REPLACE INTO s1000d_validation "
            "(id,revision_id,validation_type,result) "
            "VALUES ('validation-1','revision-1',"
            "'xsd','failed')"
        )

    def test_validation_upsert_blocked(self):

        self.install()

        self.blocked(
            "INSERT INTO s1000d_validation "
            "(id,revision_id,validation_type,result) "
            "VALUES ('validation-1','revision-1',"
            "'xsd','failed') "
            "ON CONFLICT(id) DO UPDATE "
            "SET result=excluded.result"
        )

    def test_audit_append_allowed(self):

        self.install()

        self.c.execute(
            "INSERT INTO audit_logs "
            "(event_id,module,action,result) "
            "VALUES ('event-2','users','TEST','success')"
        )

        self.c.commit()

        self.assertEqual(
            self.c.execute(
                "SELECT COUNT(*) FROM audit_logs"
            ).fetchone()[0],
            2
        )

    def test_validation_append_allowed(self):

        self.install()

        self.c.execute(
            "INSERT INTO s1000d_validation "
            "(id,revision_id,validation_type,result) "
            "VALUES ('validation-2','revision-1',"
            "'xsd','passed')"
        )

        self.c.commit()

        self.assertEqual(
            self.c.execute(
                "SELECT COUNT(*) FROM s1000d_validation"
            ).fetchone()[0],
            2
        )

    def test_install_idempotent(self):

        self.install()
        self.install()

        self.assertTrue(
            verify_record_protection(self.c)
        )

    def test_outer_transaction_rollback(self):

        self.c.execute("BEGIN IMMEDIATE")

        install_record_protection(self.c)

        self.c.rollback()

        self.assertEqual(
            self.c.execute(
                "SELECT COUNT(*) FROM sqlite_schema "
                "WHERE type='trigger' "
                "AND name LIKE 'ax_v5_%'"
            ).fetchone()[0],
            0
        )

    def test_schema_version_not_changed(self):

        self.install()

        self.assertEqual(
            self.c.execute(
                "PRAGMA user_version"
            ).fetchone()[0],
            4
        )

    def test_missing_trigger_detected(self):

        self.install()

        self.c.execute(
            "DROP TRIGGER ax_v5_audit_logs_no_update"
        )

        with self.assertRaises(RecordProtectionError):
            verify_record_protection(self.c)

    def test_conflicting_trigger_detected(self):

        self.c.execute(
            "CREATE TRIGGER ax_v5_audit_logs_no_update "
            "BEFORE UPDATE ON audit_logs "
            "BEGIN SELECT 1; END"
        )

        self.c.execute("BEGIN IMMEDIATE")

        with self.assertRaises(RecordProtectionError):
            install_record_protection(self.c)

        self.assertEqual(
            self.c.execute(
                "SELECT COUNT(*) FROM sqlite_schema "
                "WHERE type='trigger' "
                "AND name LIKE 'ax_v5_%'"
            ).fetchone()[0],
            1
        )

        self.c.rollback()

    def test_missing_table_detected(self):

        self.c.execute(
            "DROP TABLE s1000d_validation"
        )

        self.c.execute("BEGIN IMMEDIATE")

        with self.assertRaises(RecordProtectionError):
            install_record_protection(self.c)

        self.c.rollback()

    def test_unexpected_unique_constraint_rejected(self):

        self.c.execute(
            "CREATE UNIQUE INDEX unexpected_unique "
            "ON audit_logs(action)"
        )

        self.c.execute("BEGIN IMMEDIATE")

        with self.assertRaises(RecordProtectionError):
            install_record_protection(self.c)

        self.c.rollback()

    def test_recursive_triggers_enabled(self):

        self.c.execute(
            "PRAGMA recursive_triggers=ON"
        )

        self.install()

        self.blocked(
            "INSERT OR REPLACE INTO audit_logs "
            "(event_id,module,action,result) "
            "VALUES ('event-1','users','CHANGED','success')"
        )

    def test_original_audit_triggers_preserved(self):

        self.c.execute(
            "CREATE TRIGGER audit_no_update "
            "BEFORE UPDATE ON audit_logs "
            "BEGIN SELECT RAISE(ABORT,'Original'); END"
        )

        before = self.c.execute(
            "SELECT sql FROM sqlite_schema "
            "WHERE name='audit_no_update'"
        ).fetchone()[0]

        self.install()

        after = self.c.execute(
            "SELECT sql FROM sqlite_schema "
            "WHERE name='audit_no_update'"
        ).fetchone()[0]

        self.assertEqual(before, after)

    def test_integrity_check(self):

        self.install()

        self.assertEqual(
            self.c.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0],
            "ok"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
