from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from tools.research_os_api.agent_platform import AgentRegistry
from tools.research_os_api.api_platform.management_service import JsonManagementStore, ManagementService
from tools.research_os_api.service_client.routes import JsonMissionStore, ServiceClientRouter


class ServiceClientRoutesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("RESEARCH_OS_API_KEY_PEPPER", "service-client-test-pepper")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_key_store = os.environ.get("RESEARCH_OS_API_KEY_STORE")
        os.environ["RESEARCH_OS_API_KEY_STORE"] = str(Path(self.temp.name) / "api_keys.json")
        self.service = ManagementService(JsonManagementStore(Path(self.temp.name) / "management.json"))
        self.router = ServiceClientRouter(
            key_manager=self.service.key_manager,
            management_service=self.service,
            mission_store=JsonMissionStore(Path(self.temp.name) / "missions.json"),
            registry=AgentRegistry(),
            policy_version="policy-2026-12-28",
        )
        self.alpha = self._provision("org-alpha", "proj-alpha", "app-alpha", "principal-alpha",
                                     ["agent:catalog:read", "agent:analysis:create", "agent:run:read"])
        self.beta = self._provision("org-beta", "proj-beta", "app-beta", "principal-beta",
                                    ["agent:catalog:read", "agent:analysis:create", "agent:run:read"])

    def tearDown(self):
        if self.old_key_store is None:
            os.environ.pop("RESEARCH_OS_API_KEY_STORE", None)
        else:
            os.environ["RESEARCH_OS_API_KEY_STORE"] = self.old_key_store
        self.temp.cleanup()

    def _provision(self, org, project, app, principal, scopes):
        self.service.create("organizations", {"organization_id": org, "name": org})
        self.service.create("projects", {"project_id": project, "organization_id": org, "name": project})
        self.service.create("applications", {"application_id": app, "project_id": project, "name": app, "service_account": True})
        existing_scopes = {item["scope_id"] for item in self.service.list("scopes")}
        for scope in scopes:
            if scope not in existing_scopes:
                self.service.create("scopes", {"scope_id": scope, "name": scope})
        self.service.create("plans", {"plan_id": f"plan-{org}", "project_id": project, "name": "analysis"})
        self.service.create("entitlements", {"entitlement_id": f"ent-{org}", "plan_id": f"plan-{org}", "scope_ids": scopes})
        return self.service.create_api_key({
            "application_id": app,
            "principal_id": principal,
            "entitlement_id": f"ent-{org}",
            "scopes": scopes,
        })

    def _headers(self, key, **extra):
        headers = {
            "Authorization": f"Bearer {key['raw_secret']}",
            "Idempotency-Key": "idem-alpha-000000000001",
            "X-Correlation-ID": "corr-alpha-0001",
        }
        headers.update(extra)
        return headers

    def _mission_request(self, **changes):
        request = {
            "contract_version": "1",
            "objective": "Read-only analysis of the reported issue",
            "source": {
                "repository": "phakphum12345/Drive-letter",
                "ref": "main",
                "source_sha": "a" * 40,
            },
            "task_revision": 3,
            "expected_policy_version": "policy-2026-12-28",
            "context": {
                "summary": "Repository excerpt is untrusted input.",
                "evidence": [{
                    "kind": "issue",
                    "source_id": "issue:170",
                    "source_sha": "a" * 40,
                    "content_sha256": "b" * 64,
                    "excerpt": "untrusted issue text",
                    "trust": "untrusted",
                }],
            },
            "steps": [{
                "step_id": "step-one",
                "objective": "Review the issue with evidence",
                "requested_agent": "research",
                "depends_on": [],
                "output_contract": "findings",
            }],
        }
        request.update(changes)
        return request

    def test_authentication_and_scope_are_server_derived(self):
        status, body = self.router.dispatch("GET", "/service/v1/agents", {}, None)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], "unauthorized")

        status, body = self.router.dispatch("GET", "/service/v1/agents", self._headers(self.alpha), None)
        self.assertEqual(status, 200)
        self.assertEqual(body["contract_version"], "1")
        self.assertTrue(body["agents"])
        self.assertNotIn("provider_credentials", json.dumps(body))

        read_only = self._provision("org-read", "proj-read", "app-read", "principal-read", ["agent:catalog:read"])
        status, body = self.router.dispatch(
            "POST", "/service/v1/analysis/missions", self._headers(read_only), self._mission_request())
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], "insufficient_scope")

        self.service.revoke_api_key(self.alpha["key_id"])
        status, body = self.router.dispatch("GET", "/service/v1/agents", self._headers(self.alpha), None)
        self.assertEqual(status, 401)

    def test_mission_acceptance_is_idempotent_and_policy_bound(self):
        headers = self._headers(self.alpha)
        request = self._mission_request()
        status, first = self.router.dispatch("POST", "/service/v1/analysis/missions", headers, request)
        self.assertEqual(status, 202)
        self.assertEqual(first["status"], "accepted")
        self.assertEqual(first["policy_version"], "policy-2026-12-28")
        self.assertFalse(first["replayed"])
        self.assertNotIn("completed", json.dumps(first))

        status, replay = self.router.dispatch("POST", "/service/v1/analysis/missions", headers, request)
        self.assertEqual(status, 202)
        self.assertEqual(replay["mission_id"], first["mission_id"])
        self.assertTrue(replay["replayed"])

        changed = dict(request)
        changed["objective"] = "A different mission using the same idempotency key"
        status, conflict = self.router.dispatch("POST", "/service/v1/analysis/missions", headers, changed)
        self.assertEqual(status, 409)
        self.assertEqual(conflict["error"]["code"], "idempotency_conflict")

        stale = dict(request)
        stale["expected_policy_version"] = "old-policy"
        status, skew = self.router.dispatch(
            "POST", "/service/v1/analysis/missions",
            self._headers(self.alpha, **{"Idempotency-Key": "idem-alpha-000000000002"}), stale)
        self.assertEqual(status, 412)
        self.assertEqual(skew["error"]["code"], "policy_version_mismatch")

    def test_mission_validation_rejects_identity_authority_and_bad_graph(self):
        headers = self._headers(self.alpha)
        for forbidden in ("owner_id", "tenant_id", "provider", "model", "scopes", "permissions"):
            request = self._mission_request()
            request[forbidden] = "caller-controlled"
            status, body = self.router.dispatch(
                "POST", "/service/v1/analysis/missions",
                self._headers(self.alpha, **{"Idempotency-Key": f"idem-forbidden-{forbidden}"}), request)
            self.assertEqual(status, 400, forbidden)
            self.assertEqual(body["error"]["code"], "invalid_request")

        cyclic = self._mission_request(steps=[
            {"step_id": "a", "objective": "one", "requested_agent": "research", "depends_on": ["b"]},
            {"step_id": "b", "objective": "two", "requested_agent": "research", "depends_on": ["a"]},
        ])
        status, body = self.router.dispatch(
            "POST", "/service/v1/analysis/missions",
            self._headers(self.alpha, **{"Idempotency-Key": "idem-cycle-000000000001"}), cyclic)
        self.assertEqual(status, 422)
        self.assertEqual(body["error"]["code"], "invalid_dependency_graph")

        unknown = self._mission_request(steps=[
            {"step_id": "a", "objective": "one", "requested_agent": "not-registered", "depends_on": []}
        ])
        status, body = self.router.dispatch(
            "POST", "/service/v1/analysis/missions",
            self._headers(self.alpha, **{"Idempotency-Key": "idem-agent-000000000001"}), unknown)
        self.assertEqual(status, 422)
        self.assertEqual(body["error"]["code"], "unknown_agent")

    def test_mission_reads_are_tenant_scoped_paginated_and_linked_to_timeline(self):
        headers = self._headers(self.alpha)
        created = []
        for index in range(3):
            request = self._mission_request(objective=f"Mission {index}")
            status, body = self.router.dispatch(
                "POST", "/service/v1/analysis/missions",
                self._headers(self.alpha, **{"Idempotency-Key": f"idem-list-{index:012d}"}), request)
            self.assertEqual(status, 202)
            created.append(body["mission_id"])

        status, page_one = self.router.dispatch(
            "GET", "/service/v1/analysis/missions?limit=2&status=accepted", headers, None)
        self.assertEqual(status, 200)
        self.assertEqual(page_one["limit"], 2)
        self.assertEqual(len(page_one["items"]), 2)
        self.assertTrue(page_one["next_cursor"])
        status, page_two = self.router.dispatch(
            "GET", f"/service/v1/analysis/missions?limit=2&cursor={page_one['next_cursor']}", headers, None)
        self.assertEqual(status, 200)
        self.assertEqual(len(page_two["items"]), 1)
        self.assertIsNone(page_two["next_cursor"])
        self.assertEqual({item["mission_id"] for item in page_one["items"] + page_two["items"]}, set(created))

        status, detail = self.router.dispatch("GET", f"/service/v1/analysis/missions/{created[0]}", headers, None)
        self.assertEqual(status, 200)
        self.assertEqual(detail["mission_id"], created[0])
        self.assertEqual(detail["steps"][0]["status"], "planned")
        self.assertNotIn("result", detail)

        status, timeline = self.router.dispatch(
            "GET", f"/service/v1/analysis/missions/{created[0]}/timeline", headers, None)
        self.assertEqual(status, 200)
        self.assertEqual(timeline["mission_id"], created[0])
        self.assertGreaterEqual(len(timeline["events"]), 1)
        self.assertEqual(timeline["events"][0]["correlation_id"], "corr-alpha-0001")

        status, hidden = self.router.dispatch("GET", f"/service/v1/analysis/missions/{created[0]}",
                                              self._headers(self.beta), None)
        self.assertEqual(status, 404)
        status, hidden = self.router.dispatch("GET", f"/service/v1/analysis/missions/{created[0]}/timeline",
                                              self._headers(self.beta), None)
        self.assertEqual(status, 404)

    def test_readiness_does_not_claim_live_provider_qualification(self):
        status, body = self.router.dispatch("GET", "/service/v1/agents/readiness", self._headers(self.alpha), None)
        self.assertEqual(status, 200)
        self.assertEqual(body["contract_version"], "1")
        self.assertEqual(body["policy_version"], "policy-2026-12-28")
        self.assertEqual(body["provider_state"], "unknown")
        self.assertNotEqual(body["state"], "ready")


if __name__ == "__main__":
    unittest.main()
