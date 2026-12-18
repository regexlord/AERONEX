import json
import sqlite3
import unittest

from dataclasses import FrozenInstanceError
from datetime import datetime

from backend.audit_core_v5 import (
    AuditActor,
    AuditContractError,
    AuditService,
    EVENT_REGISTRY,
    build_event,
)


class AuditCoreTests(unittest.TestCase):

    def setUp(self):

        self.actor = AuditActor(
            "1",
            "synthetic-admin",
            "01"
        )

    def event(self, **fields):

        return build_event(
            "USER_UPDATED",
            self.actor,
            **fields
        )

    def test_registered_event(self):

        event = self.event()

        self.assertEqual(event.module, "users")
        self.assertEqual(event.action, "USER_UPDATED")

    def test_unique_event_id(self):

        self.assertNotEqual(
            self.event().event_id,
            self.event().event_id
        )

    def test_utc_timestamp(self):

        value = datetime.fromisoformat(
            self.event().timestamp
        )

        self.assertEqual(
            value.utcoffset().total_seconds(),
            0
        )

    def test_actor_snapshot(self):

        record = self.event().as_record()

        self.assertEqual(record["actor_id"], "1")
        self.assertEqual(
            record["username"],
            "synthetic-admin"
        )
        self.assertEqual(record["role"], "01")

    def test_integer_actor_id(self):

        actor = AuditActor(
            123,
            "synthetic",
            "02"
        )

        self.assertEqual(actor.actor_id, "123")

    def test_immutable_event(self):

        event = self.event()

        with self.assertRaises(FrozenInstanceError):
            event.result = "failure"

    def test_immutable_actor(self):

        with self.assertRaises(FrozenInstanceError):
            self.actor.role = "02"

    def test_immutable_registry(self):

        with self.assertRaises(TypeError):
            EVENT_REGISTRY["UNKNOWN"] = "test"

    def test_unknown_event_rejected(self):

        with self.assertRaises(AuditContractError):
            build_event("UNKNOWN", self.actor)

    def test_invalid_role_rejected(self):

        with self.assertRaises(AuditContractError):
            AuditActor("1", "synthetic", "99")

    def test_partial_actor_rejected(self):

        with self.assertRaises(AuditContractError):
            AuditActor(None, "synthetic", "01")

    def test_invalid_actor_type_rejected(self):

        with self.assertRaises(AuditContractError):
            build_event(
                "USER_UPDATED",
                {"role": "01"}
            )

    def test_anonymous_login_failure(self):

        event = build_event(
            "LOGIN_FAILED",
            AuditActor.anonymous(),
            result="failure",
            reason="invalid_credentials"
        )

        self.assertIsNone(event.actor.actor_id)

    def test_anonymous_user_mutation_rejected(self):

        with self.assertRaises(AuditContractError):
            build_event(
                "USER_UPDATED",
                AuditActor.anonymous()
            )

    def test_invalid_result_rejected(self):

        with self.assertRaises(AuditContractError):
            self.event(result="unknown")

    def test_arbitrary_reason_rejected(self):

        with self.assertRaises(AuditContractError):
            self.event(reason="password=secret")

    def test_inconsistent_result_rejected(self):

        with self.assertRaises(AuditContractError):
            self.event(
                result="failure",
                reason="completed"
            )

    def test_denial_contract(self):

        event = build_event(
            "ACCESS_DENIED",
            self.actor,
            result="denied",
            reason="insufficient_permission"
        )

        self.assertEqual(event.result, "denied")

    def test_denial_success_rejected(self):

        with self.assertRaises(AuditContractError):
            build_event(
                "ACCESS_DENIED",
                self.actor
            )

    def test_resource_identity(self):

        event = self.event(
            resource_type="user",
            resource_id=12
        )

        self.assertEqual(event.resource_id, "12")

    def test_resource_type_required(self):

        with self.assertRaises(AuditContractError):
            self.event(resource_id=12)

    def test_invalid_resource_rejected(self):

        with self.assertRaises(AuditContractError):
            self.event(
                resource_type="user",
                resource_id="../private"
            )

    def test_request_correlation(self):

        event = self.event(
            request_id="request-001"
        )

        self.assertEqual(
            event.request_id,
            "request-001"
        )

    def test_empty_request_id_rejected(self):

        with self.assertRaises(AuditContractError):
            self.event(request_id="")

    def test_approved_state(self):

        event = self.event(
            previous_state={"active": True},
            new_state={"active": False}
        )

        record = event.as_record()

        self.assertTrue(
            record["previous_state"]["active"]
        )

        self.assertFalse(
            record["new_state"]["active"]
        )

    def test_state_snapshot(self):

        state = {"active": True}

        event = self.event(new_state=state)

        state["active"] = False

        self.assertTrue(
            event.as_record()["new_state"]["active"]
        )

    def test_sensitive_fields_rejected(self):

        for key in (
            "password",
            "password_hash",
            "token",
            "session_token",
            "cookie",
            "authorization",
            "secret",
            "api_key",
            "file_content"
        ):

            with self.subTest(key=key):

                with self.assertRaises(
                    AuditContractError
                ):
                    self.event(
                        new_state={key: "secret"}
                    )

    def test_nested_state_rejected(self):

        with self.assertRaises(AuditContractError):
            self.event(
                new_state={
                    "status": {"token": "secret"}
                }
            )

    def test_secret_in_status_rejected(self):

        with self.assertRaises(AuditContractError):
            self.event(
                new_state={"status": "secret-token"}
            )

    def test_invalid_boolean_rejected(self):

        with self.assertRaises(AuditContractError):
            self.event(
                new_state={"active": 1}
            )

    def test_invalid_revision_rejected(self):

        with self.assertRaises(AuditContractError):
            self.event(
                new_state={"revision": -1}
            )

    def test_json_serialization(self):

        record = self.event().as_record()

        self.assertEqual(
            json.loads(json.dumps(record)),
            record
        )

    def test_service_writes_once(self):

        records = []

        service = AuditService(records.append)

        event = service.record(
            "USER_UPDATED",
            self.actor
        )

        self.assertEqual(
            records,
            [event.as_record()]
        )

    def test_invalid_event_not_written(self):

        records = []

        service = AuditService(records.append)

        with self.assertRaises(AuditContractError):
            service.record(
                "UNKNOWN",
                self.actor
            )

        self.assertEqual(records, [])

    def test_writer_failure_propagated(self):

        def writer(record):
            raise RuntimeError("writer unavailable")

        service = AuditService(writer)

        with self.assertRaises(RuntimeError):
            service.record(
                "USER_UPDATED",
                self.actor
            )

    def test_invalid_writer_rejected(self):

        with self.assertRaises(AuditContractError):
            AuditService(None)

    def test_future_aviation_event_contract(self):

        event = build_event(
            "WORK_ORDER_MATCHED",
            self.actor,
            resource_type="work_order",
            resource_id="WO-001"
        )

        self.assertEqual(
            event.module,
            "maintenance"
        )

    def test_transaction_rollback(self):

        connection = sqlite3.connect(":memory:")

        try:

            connection.execute(
                "CREATE TABLE operation(id INTEGER)"
            )

            connection.execute(
                "CREATE TABLE audit(payload TEXT)"
            )

            def writer(record):

                connection.execute(
                    "INSERT INTO audit VALUES (?)",
                    (json.dumps(record),)
                )

            service = AuditService(writer)

            with self.assertRaises(RuntimeError):

                with connection:

                    connection.execute(
                        "INSERT INTO operation VALUES (1)"
                    )

                    service.record(
                        "USER_UPDATED",
                        self.actor
                    )

                    raise RuntimeError(
                        "Synthetic transaction failure"
                    )

            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM operation"
                ).fetchone()[0],
                0
            )

            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM audit"
                ).fetchone()[0],
                0
            )

        finally:
            connection.close()

    def test_transaction_commit(self):

        connection = sqlite3.connect(":memory:")

        try:

            connection.execute(
                "CREATE TABLE operation(id INTEGER)"
            )

            connection.execute(
                "CREATE TABLE audit(payload TEXT)"
            )

            def writer(record):

                connection.execute(
                    "INSERT INTO audit VALUES (?)",
                    (json.dumps(record),)
                )

            service = AuditService(writer)

            with connection:

                connection.execute(
                    "INSERT INTO operation VALUES (1)"
                )

                service.record(
                    "USER_UPDATED",
                    self.actor
                )

            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM operation"
                ).fetchone()[0],
                1
            )

            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM audit"
                ).fetchone()[0],
                1
            )

        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
