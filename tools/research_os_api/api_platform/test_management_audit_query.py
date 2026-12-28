from __future__ import annotations

import json
import unittest
from urllib.parse import quote

from tools.research_os_api.api_platform.management_http import ManagementHTTP


class _AuditStore:
    def __init__(self, events):
        self.events = events
        self.mutated = False

    def audit(self):
        return [dict(event) for event in self.events]

    def snapshot(self):
        self.mutated = True
        return {}


class _ReadOnlyService:
    def __init__(self, events):
        self.store = _AuditStore(events)


def _event(actor, resource, identifier, action, outcome, timestamp, **extra):
    return {
        "actor": actor,
        "resource": resource,
        "identifier": identifier,
        "action": action,
        "outcome": outcome,
        "timestamp": timestamp,
        **extra,
    }


class ManagementAuditQueryTests(unittest.TestCase):
    def setUp(self):
        self.events = [
            _event("owner-1", "projects", "p-1", "create", "success",
                   "2026-12-01T10:00:00Z"),
            _event("owner-1", "apis", "api-1", "publish", "success",
                   "2026-12-02T10:00:00Z", token="owner-1-secret-token",
                   payload={"raw_secret": "raw-secret-value", "session_id": "session-secret"}),
            _event("owner-1", "apis", "api-1", "disable", "failure",
                   "2026-12-03T10:00:00Z", authorization="Bearer secret-auth"),
            _event("owner-2", "projects", "p-2", "create", "success",
                   "2026-12-02T11:00:00Z"),
        ]
        self.http = ManagementHTTP(
            _ReadOnlyService(self.events),
            lambda headers: headers.get("principal"),
        )
        self.owner = {"principal": {"user_id": "owner-1", "role": "OWNER"}}
        self.user = {"principal": {"user_id": "owner-1", "role": "USER"}}

    def dispatch(self, path, headers=None, method="GET", body=None):
        return self.http.dispatch(method, path, self.owner if headers is None else headers, body or {})

    def test_audit_requires_owner_and_read_only_get(self):
        status, payload = self.dispatch("/platform/v1/audit", {})
        self.assertEqual(401, status)
        status, payload = self.dispatch("/platform/v1/audit", self.user)
        self.assertEqual(403, status)
        self.assertEqual("owner_required", payload["error"])
        status, payload = self.dispatch("/platform/v1/audit", method="POST")
        self.assertEqual(405, status)
        self.assertFalse(self.http.service.store.mutated)

    def test_audit_is_owner_scoped_and_supports_bounded_filters(self):
        status, payload = self.dispatch(
            "/platform/v1/audit?resource=apis&action=publish&outcome=success"
            "&identifier=api-1&since=2026-12-02T00:00:00Z&until=2026-12-03T00:00:00Z"
        )
        self.assertEqual(200, status)
        self.assertEqual(1, payload["count"])
        self.assertEqual("api-1", payload["items"][0]["identifier"])

        status, payload = self.dispatch("/platform/v1/audit?resource=projects")
        self.assertEqual(200, status)
        self.assertEqual([e["identifier"] for e in payload["items"]], ["p-1"])
        self.assertNotIn("p-2", json.dumps(payload))

        status, payload = self.dispatch("/platform/v1/audit?owner_id=owner-2")
        self.assertEqual(400, status)

    def test_audit_filters_reject_malformed_values(self):
        for query in (
            "limit=0", "limit=-1", "limit=101", "limit=abc",
            "offset=-1", "offset=1000001", "offset=x",
            "since=not-a-date", "since=2026-12-03T00:00:00Z&until=2026-12-01T00:00:00Z",
            "cursor=not-a-cursor", "resource=projects&resource=apis",
        ):
            with self.subTest(query=query):
                status, payload = self.dispatch("/platform/v1/audit?" + query)
                self.assertEqual(400, status, payload)

    def test_audit_pagination_is_stable_and_cursor_cannot_be_tampered(self):
        status, first = self.dispatch("/platform/v1/audit?limit=1")
        self.assertEqual(200, status)
        self.assertEqual(1, first["count"])
        self.assertEqual("p-1", first["items"][0]["identifier"])
        cursor = first.get("next_cursor")
        self.assertTrue(cursor)

        status, second = self.dispatch("/platform/v1/audit?limit=1&cursor=" + quote(cursor))
        self.assertEqual(200, status)
        self.assertEqual(1, second["count"])
        self.assertEqual("api-1", second["items"][0]["identifier"])
        self.assertNotEqual(first["items"], second["items"])

        status, payload = self.dispatch(
            "/platform/v1/audit?limit=1&resource=projects&cursor=" + quote(cursor)
        )
        self.assertEqual(400, status)
        status, payload = self.dispatch("/platform/v1/audit?cursor=" + quote(cursor[:-1] + "x"))
        self.assertEqual(400, status)

    def test_audit_output_omits_secret_material_and_payloads(self):
        status, payload = self.dispatch("/platform/v1/audit")
        self.assertEqual(200, status)
        rendered = json.dumps(payload)
        for secret in (
            "owner-1-secret-token", "raw-secret-value", "session-secret",
            "Bearer secret-auth", "authorization", "payload",
        ):
            self.assertNotIn(secret, rendered)
        for item in payload["items"]:
            self.assertLessEqual(
                set(item),
                {"actor", "resource", "identifier", "action", "outcome", "timestamp"},
            )


if __name__ == "__main__":
    unittest.main()
