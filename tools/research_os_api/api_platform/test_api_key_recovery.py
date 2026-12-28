import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from tools.research_os_api.api_platform.management_service import JsonManagementStore, ManagementService


class APIKeyRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("RESEARCH_OS_API_KEY_PEPPER", "test-only-pepper")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original_key_store = os.environ.get("RESEARCH_OS_API_KEY_STORE")
        os.environ["RESEARCH_OS_API_KEY_STORE"] = str(Path(self.temp.name) / "api_keys.json")
        self.management_path = Path(self.temp.name) / "management.json"
        self.service = ManagementService(JsonManagementStore(self.management_path))
        self.service.create("organizations", {"organization_id": "org-1", "name": "Research"})
        self.service.create("projects", {"project_id": "proj-1", "organization_id": "org-1", "name": "Platform"})
        self.service.create("applications", {"application_id": "app-1", "project_id": "proj-1", "name": "Console"})
        self.service.create("scopes", {"scope_id": "scope:read", "name": "scope:read"})
        self.service.create("scopes", {"scope_id": "scope:write", "name": "scope:write"})
        self.service.create("plans", {"plan_id": "plan-1", "project_id": "proj-1", "name": "default"})
        self.service.create("entitlements", {"entitlement_id": "ent-1", "plan_id": "plan-1", "scope_ids": ["scope:read"]})

    def tearDown(self):
        if self.original_key_store is None:
            os.environ.pop("RESEARCH_OS_API_KEY_STORE", None)
        else:
            os.environ["RESEARCH_OS_API_KEY_STORE"] = self.original_key_store
        self.temp.cleanup()

    def _payload(self, **extra):
        return {"application_id": "app-1", "principal_id": "principal-1", "entitlement_id": "ent-1",
                "scopes": ["scope:read"], **extra}

    def _reopen(self):
        return ManagementService(JsonManagementStore(self.management_path))

    def test_interrupted_create_does_not_leave_an_active_credential(self):
        original_write = self.service.store._write
        failed = {"done": False}

        def fail_metadata_write(value):
            if not failed["done"] and value.get("resources", {}).get("api_keys"):
                failed["done"] = True
                raise OSError("injected metadata write failure")
            return original_write(value)

        self.service.store._write = fail_metadata_write
        with self.assertRaises(OSError):
            self.service.create_api_key(self._payload())
        self.assertTrue(failed["done"])

        reopened = self._reopen()
        records = reopened.key_manager.list()
        self.assertEqual(len(records), 1)
        self.assertIsNotNone(records[0].revoked_at)
        metadata = reopened.store.get("api_keys", records[0].key_id)
        self.assertIsNotNone(metadata)
        self.assertIsNotNone(metadata["revoked_at"])
        self.assertTrue(any(event["resource"] == "api_keys" and event["action"] == "create"
                            for event in reopened.store.audit()))

    def test_interrupted_revoke_fails_closed_and_reconciles_after_restart(self):
        created = self.service.create_api_key(self._payload())
        key_id, raw_secret = created["key_id"], created["raw_secret"]
        original_write = self.service.store._write
        failed = {"done": False}

        def fail_revoked_metadata_write(value):
            metadata = value.get("resources", {}).get("api_keys", {}).get(key_id, {})
            if not failed["done"] and metadata.get("revoked_at"):
                failed["done"] = True
                raise OSError("injected metadata write failure")
            return original_write(value)

        self.service.store._write = fail_revoked_metadata_write
        with self.assertRaises(OSError):
            self.service.revoke_api_key(key_id)
        self.assertTrue(failed["done"])
        self.assertIsNone(self.service.key_manager.verify(raw_secret))

        reopened = self._reopen()
        metadata = reopened.store.get("api_keys", key_id)
        self.assertIsNotNone(metadata["revoked_at"])
        self.assertIsNone(reopened.key_manager.verify(raw_secret))
        self.assertTrue(any(event["resource"] == "api_keys" and event["action"] == "revoke"
                            for event in reopened.store.audit()))

    def test_operation_ids_are_idempotent_and_conflicts_are_rejected(self):
        payload = self._payload(operation_id="create-op-1")
        first = self.service.create_api_key(payload)
        self.assertIn("raw_secret", first)
        replay = self.service.create_api_key(payload)
        self.assertEqual(replay["key_id"], first["key_id"])
        self.assertNotIn("raw_secret", replay)
        self.assertEqual(len(self.service.list("api_keys")), 1)
        with self.assertRaises(ValueError):
            self.service.create_api_key(self._payload(operation_id="create-op-1", principal_id="principal-2"))

        key_id = first["key_id"]
        revoked = self.service.revoke_api_key(key_id, {"operation_id": "revoke-op-1"})
        replay_revoke = self.service.revoke_api_key(key_id, {"operation_id": "revoke-op-1"})
        self.assertEqual(replay_revoke["key_id"], key_id)
        self.assertEqual(replay_revoke["revoked_at"], revoked["revoked_at"])
        with self.assertRaises(ValueError):
            self.service.revoke_api_key("different-key", {"operation_id": "revoke-op-1"})

        serialized = (Path(self.temp.name) / "management.json").read_text(encoding="utf-8")
        serialized += (Path(self.temp.name) / "api_keys.json").read_text(encoding="utf-8")
        self.assertNotIn(first["raw_secret"], serialized)


if __name__ == "__main__":
    unittest.main()
