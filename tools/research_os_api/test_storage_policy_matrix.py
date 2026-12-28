from __future__ import annotations

import unittest
from pathlib import Path

try:
    from .storage_policy_matrix import (
        MATRIX,
        REQUIRED_STORE_IDS,
        is_backup_excluded_path,
        render_markdown,
        validate_matrix,
    )
except ImportError:
    from storage_policy_matrix import (
        MATRIX,
        REQUIRED_STORE_IDS,
        is_backup_excluded_path,
        render_markdown,
        validate_matrix,
    )


class StoragePolicyMatrixTests(unittest.TestCase):
    def test_matrix_is_valid_and_covers_required_stores(self):
        self.assertEqual(validate_matrix(), [])
        ids = {row["store_id"] for row in MATRIX}
        self.assertTrue(REQUIRED_STORE_IDS <= ids)
        self.assertEqual(len(ids), len(MATRIX))

    def test_every_row_has_accountable_owner_and_explicit_values(self):
        for row in MATRIX:
            self.assertTrue(row["canonical_owner"])
            self.assertNotEqual(row["canonical_owner"].strip().upper(), "UNKNOWN")
            for field in ("local_cloud", "data_sensitivity", "retention", "encryption_at_rest",
                          "encryption_in_transit", "key_owner", "key_rotation", "consistency",
                          "backup_inclusion", "migration_path", "recovery_authority", "owner_decision"):
                self.assertTrue(str(row[field]).strip(), row["store_id"])
            self.assertIn(row["backup_inclusion"], {"INCLUDED", "EXCLUDED", "UNKNOWN"})

    def test_secret_stores_are_excluded_from_generic_backup(self):
        rows = {row["store_id"]: row for row in MATRIX}
        for store_id in ("oauth_state_tokens", "oauth_handoffs", "owner_friend_memory",
                         "owner_friend_evidence", "owner_friend_learning", "owner_friend_approvals",
                         "owner_friend_traces", "api_key_records", "session_signing_secrets"):
            self.assertEqual(rows[store_id]["backup_inclusion"], "EXCLUDED", store_id)

    def test_excluded_paths_and_render_match_docs(self):
        for path in ("oauth_token.json", "nested/identity_oauth_token.json",
                     "owners/alice/memory/memory.json", "api_keys.json", "oauth_handoffs.json"):
            self.assertTrue(is_backup_excluded_path(path), path)
        self.assertFalse(is_backup_excluded_path("conversations.json"))
        self.assertFalse(is_backup_excluded_path("state.db"))
        docs = Path(__file__).resolve().parents[2] / "docs" / "STORAGE_POLICY_MATRIX.md"
        self.assertEqual(docs.read_text(encoding="utf-8"), render_markdown())


if __name__ == "__main__":
    unittest.main()
