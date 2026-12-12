"""
Tests for Phase 17 — ExecHawk-Inspired Verification, JS/SPA Surface Mining,
Explicit Map->Exploit Escalation, and Per-Domain Probe Ledger.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ai.agent_loop import AgentReport
from ai.agent_tools import analyze_javascript, dispatch_tool
from ai.browser_mapper import _CDPClient, _extract_captured_requests, map_web_application
from ai.critic_gate import CriticGate, CriticVerdict
from ai.memory_store import MemoryStore
from ai.oracle_verifier import (
    AuthzVerdict,
    extract_json_keyset,
    is_empty_collection_or_null,
    normalize_response_body,
    verify_three_state_authz,
)
from ai.recursive_orchestrator import RecursiveOrchestrator
from ai.schemas import AllocationStrategy
from deepdive.sourcemap_xref import discover_bundle_chunks, extract_js_api_surface


def _mock_resp(status: int, body: Any, ctype: str = "application/json") -> MagicMock:
    r = MagicMock()
    r.status_code = status
    txt = json.dumps(body) if isinstance(body, (dict, list)) else str(body)
    r.text = txt
    r.content = txt.encode("utf-8")
    r.headers = {"Content-Type": ctype}
    return r


class TestPhase17ExecHawkUpgrades(unittest.TestCase):
    def setUp(self):
        self.tmp_ctx = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp_ctx.name)
        self.db_path = self.root / "recon_memory.db"

    def tearDown(self):
        self.tmp_ctx.cleanup()

    def test_authz_three_state_normalization_and_truth_table(self):
        # 1. Volatile timestamps/UUIDs/nonces normalized -> real cross-user bypass detected
        priv_a = _mock_resp(200, {
            "user": {"id": "11111111-1111-1111-1111-111111111111", "email": "alice@corp.io", "role": "admin"},
            "timestamp": "2026-11-20T10:00:00Z",
            "csrf": "abcdef0123456789abcdef0123456789",
        })
        sec_b = _mock_resp(200, {
            "user": {"id": "22222222-2222-2222-2222-222222222222", "email": "alice@corp.io", "role": "admin"},
            "timestamp": "2026-11-20T10:05:12Z",
            "csrf": "fedcba9876543210fedcba9876543210",
        })
        unauth_c = _mock_resp(401, {"error": "Authentication required"})

        dec = verify_three_state_authz(priv_a, sec_b, unauth_c)
        self.assertEqual(dec.verdict, AuthzVerdict.BYPASSED)
        self.assertGreaterEqual(dec.confidence, 0.80)
        self.assertGreaterEqual(dec.json_key_similarity, 0.99)

        # 2. If unauth C also receives same payload -> PUBLIC_ENDPOINT, never BYPASSED
        unauth_pub = _mock_resp(200, {
            "user": {"id": "33333333-3333-3333-3333-333333333333", "email": "alice@corp.io", "role": "admin"},
            "timestamp": "2026-11-20T10:06:00Z",
            "csrf": "00112233445566778899aabbccddeeff",
        })
        dec_pub = verify_three_state_authz(priv_a, sec_b, unauth_pub)
        self.assertEqual(dec_pub.verdict, AuthzVerdict.PUBLIC_ENDPOINT)
        self.assertEqual(dec_pub.confidence, 0.0)

        # 3. Empty row-level collection -> EMPTY_FILTER
        empty_b = _mock_resp(200, {"items": [], "total": 0})
        rich_a = _mock_resp(200, {"items": [{"id": 10, "secret": "canary_tenant_alpha"}], "total": 1})
        dec_empty = verify_three_state_authz(rich_a, empty_b, unauth_c)
        self.assertEqual(dec_empty.verdict, AuthzVerdict.EMPTY_FILTER)
        self.assertTrue(is_empty_collection_or_null('{"data":[],"count":0}'))

        # 4. Soft-200 denial -> SOFT_DENIAL
        soft_b = _mock_resp(200, {"ok": False, "message": "Access denied for this tenant"})
        dec_soft = verify_three_state_authz(rich_a, soft_b, unauth_c)
        self.assertEqual(dec_soft.verdict, AuthzVerdict.SOFT_DENIAL)

        # 5. Cross-tenant canary leak even when schema differs -> BYPASSED with canary_hit
        leak_b = _mock_resp(200, {"preview": "Record belongs to canary_tenant_alpha"})
        dec_canary = verify_three_state_authz(rich_a, leak_b, unauth_c, canary_markers=["canary_tenant_alpha"])
        self.assertEqual(dec_canary.verdict, AuthzVerdict.BYPASSED)
        self.assertGreaterEqual(dec_canary.confidence, 0.95)
        self.assertEqual(dec_canary.canary_hit, "canary_tenant_alpha")

        self.assertIn("<UUID>", normalize_response_body("id=11111111-1111-1111-1111-111111111111"))
        self.assertIn("items[].secret", extract_json_keyset(rich_a.text))

    def test_verify_bola_authz_tool_and_critic_gate(self):
        priv_r = _mock_resp(200, {"account": "vip_org", "balance": 9900})
        sec_r = _mock_resp(200, {"account": "vip_org", "balance": 9900})
        unauth_r = _mock_resp(403, {"error": "forbidden"})

        def fake_req(method, url, headers=None, **kwargs):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if h.get("authorization") == "Bearer priv_tok":
                return priv_r
            if h.get("authorization") == "Bearer sec_tok":
                return sec_r
            return unauth_r

        with patch("ai.vuln_testers._check_scope_and_gate", return_value=(True, None, 2.0)), \
             patch("ai.vuln_testers.stealth_request", side_effect=fake_req), \
             patch("ai.vuln_testers.stealth_get", return_value=_mock_resp(403, "forbidden")):
            res = dispatch_tool("verify_bola_authz", {
                "target_url": "https://api.example.com/v1/account",
                "params": ["account_id"],
                "priv_headers": {"Authorization": "Bearer priv_tok"},
                "secondary_headers": {"Authorization": "Bearer sec_tok"},
                "canary_markers": ["vip_org"],
            })
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["three_state_authz"]["verdict"], "bypassed")
        self.assertGreaterEqual(res["findings_count"], 1)

        # CriticGate blocks BOLA report backed only by public_endpoint/empty_filter verdict
        gate = CriticGate(enabled=False)
        bad_rep = AgentReport({
            "verdict": "HIGH",
            "summary": "IDOR detected on /v1/items",
            "vulnerabilities": [{
                "type": "IDOR / BOLA",
                "url": "https://api.example.com/v1/items",
                "evidence": "Three-state verifier returned public_endpoint",
                "poc_curl": "curl -s https://api.example.com/v1/items",
            }],
            "confidence": 0.9,
        }, "https://api.example.com/v1/items", 2)
        review = gate.evaluate(bad_rep, run_llm=False)
        self.assertEqual(review.verdict, CriticVerdict.FALSE_POSITIVE)

    def test_js_chunk_callsite_mining_and_cdp_idle_and_auth_redaction(self):
        js_entry = """
        import "/_next/static/chunks/orders-chunk.abc123.js";
        const base = window.API_BASE;
        fetch(`${base}/api/v2/orders/${orderId}`, { method: "POST" });
        axios.patch(`https://api.acme.com/v1/tenants/${tenantId}/members`);
        fetch("https://tracker.thirdparty.io/api/collect", { method: "POST" });
        """
        chunks = discover_bundle_chunks(js_entry, base_url="https://app.acme.com/assets/main.js")
        self.assertIn("https://app.acme.com/_next/static/chunks/orders-chunk.abc123.js", chunks)

        surf = extract_js_api_surface(js_entry, base_url="https://app.acme.com/assets/main.js")
        self.assertIn("/api/v2/orders/{orderId}", surf["endpoints"])
        self.assertIn("https://api.acme.com/v1/tenants/{tenantId}/members", surf["endpoints"])
        self.assertNotIn("https://tracker.thirdparty.io/api/collect", surf["endpoints"])
        self.assertIn("orderId", surf["id_params"])
        self.assertIn("tenantId", surf["id_params"])
        methods_by_path = {cs["path"]: cs["method"] for cs in surf["call_sites"]}
        self.assertEqual(methods_by_path["/api/v2/orders/{orderId}"], "POST")
        self.assertEqual(methods_by_path["https://api.acme.com/v1/tenants/{tenantId}/members"], "PATCH")

        # analyze_javascript follows chunks cleanly
        entry_resp = _mock_resp(200, 'import "/assets/chunk-12ab.js";', ctype="application/javascript")
        chunk_resp = _mock_resp(200, 'axios.delete(`/api/v1/users/${userId}`);', ctype="application/javascript")
        with patch("ai.agent_tools._enforce_tool_policy", return_value=(True, None, 0)), \
             patch("ai.agent_tools.common.auth_for", return_value={}), \
             patch("ai.agent_tools.stealth_get", side_effect=[entry_resp, chunk_resp]), \
             patch("deepdive.sourcemap_xref.correlate_bundle_with_sourcemaps", return_value={"correlated_sourcemap_endpoints": []}):
            js_out = analyze_javascript("https://app.acme.com/app.js")
        self.assertEqual(js_out["status"], "ok")
        self.assertIn("/api/v1/users/{userId}", js_out["endpoints_found"])
        self.assertIn("userId", js_out["id_params"])

        # CDP request capture records per-host auth scheme WITHOUT leaking raw Bearer secrets
        events = [
            {"method": "Network.requestWillBeSent", "params": {
                "requestId": "req1", "type": "XHR",
                "request": {
                    "url": "https://api.acme.com/v1/me?token=secret_tok_123",
                    "method": "GET",
                    "headers": {"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.supersecret.sig"},
                },
            }},
            {"method": "Network.loadingFinished", "params": {"requestId": "req1"}},
        ]
        captured = _extract_captured_requests(events, prog_rec=None, role_name="session_a")
        self.assertEqual(captured[0]["host"], "api.acme.com")
        self.assertEqual(captured[0]["auth_headers_used"], ["authorization"])

        # Network idle stops cleanly when all inflight IDs settle
        fake_cdp = _CDPClient.__new__(_CDPClient)
        fake_cdp.ws = MagicMock()
        fake_cdp.ws.sock = MagicMock()
        fake_cdp.ws.recv_text.side_effect = [
            json.dumps({"method": "Network.loadingFinished", "params": {"requestId": "r1"}}),
            None,
        ]
        fake_cdp.events = [{"method": "Network.requestWillBeSent", "params": {"requestId": "r1"}}]
        fake_cdp.wait_for_network_idle(idle_ms=200, max_wait=0.6)

        # Manual ExecEndpoints companion file import
        import common
        prog_dir = self.root / "recon" / "acme"
        prog_dir.mkdir(parents=True, exist_ok=True)
        (prog_dir / "manual_endpoints.json").write_text(
            json.dumps({"endpoints": [{"url": "https://api.acme.com/v2/admin/billing"}]}),
            encoding="utf-8",
        )
        with patch("ai.browser_mapper.RECON", self.root / "recon"), \
             patch("ai.browser_mapper.load_program_record", return_value=None), \
             patch("ai.browser_mapper.check_action_policy", return_value={"allowed": True}), \
             patch("ai.browser_mapper._find_browser_binary", return_value="/usr/bin/chrome"), \
             patch("ai.browser_mapper._run_cdp_browser_role", return_value={"role": "guest", "status": "ok", "captured_requests": captured}):
            m_res = map_web_application("https://app.acme.com", program_handle="acme")
        self.assertEqual(m_res["manual_endpoints_imported"], 1)
        self.assertIn("/v2/admin/billing", m_res["discovered_endpoints"])
        self.assertEqual(m_res["auth_hosts"], {"api.acme.com": ["authorization"]})

    def test_explicit_map_stage_capped_escalation_and_probe_ledger(self):
        # 1. Verify probe_ledger persists & retrieves traps cleanly
        mem = MemoryStore(db_path=self.db_path)
        mem.record_probe_outcome(
            "https://portal.acme.com", "acme.com", "acme",
            action_name="spa_check", status="trap", trap_kind="spa_catchall", note="same 200 hash",
        )
        mem2 = MemoryStore(db_path=self.db_path)
        ledger = mem2.get_probe_ledger("https://portal.acme.com", root_domain="acme.com")
        self.assertIn("spa_catchall", ledger["traps"])
        self.assertIn("spa_check", ledger["tried_actions"])

        # 2. EXPLORATION signals with JS/API surface run Map and escalate up to max_deep_escalations_per_program=1
        mock_client = MagicMock()
        mock_handoff = MagicMock()
        mock_handoff.allocation_strategy = AllocationStrategy.EXPLORATION
        mock_handoff.final_priority_score = 5.4
        mock_handoff.confidence_score = 0.8
        mock_handoff.iteration_count = 0
        mock_handoff.summary = "Auth portal with JS bundles"
        mock_handoff.key_findings = ["Login SPA"]
        mock_handoff.trigger_flags = []
        mock_handoff.suggested_next_actions = "Inspect JS"
        mock_client.analyze_asset.return_value = mock_handoff

        mock_agent = MagicMock()
        orch = RecursiveOrchestrator(
            program_handle="acme",
            output_dir=self.root / "out_acme",
            cognitive_client=mock_client,
            memory_store=mem2,
            tactical_executor=MagicMock(),
            autonomous_agent=mock_agent,
            max_deep_escalations_per_program=1,
        )

        with patch("common.check_action_policy", return_value={"allowed": True}), \
             patch("ai.agent_tools.analyze_javascript", return_value={
                 "status": "ok",
                 "endpoints_found": ["/api/v1/users", "/api/v1/orders", "/api/v1/invoices"],
                 "id_params": ["orderId"],
                 "call_sites": [{"method": "GET", "path": "/api/v1/orders/{orderId}"}],
             }):
            orch.process_signal({"url": "https://portal1.acme.com", "status_code": 200, "js_urls": ["https://portal1.acme.com/app.js"]})
            orch.process_signal({"url": "https://portal2.acme.com", "status_code": 200, "js_urls": ["https://portal2.acme.com/app.js"]})

        # Only 1 escalated because cap=1; second is blocked by escalation cap; and ledger updated
        self.assertEqual(mock_agent.run_agent_on_target.call_count, 1)
        passed_findings = mock_agent.run_agent_on_target.call_args[1]["existing_findings"]
        self.assertTrue(any("[TRUST BOUNDARY MAP]" in f for f in passed_findings))
        self.assertIn("surface_map", mem2.get_probe_ledger("https://portal1.acme.com")["tried_actions"])

        # Empty EXPLORATION signal (no JS / no endpoints) does NOT trigger AgentBrain
        mock_agent.reset_mock()
        orch2 = RecursiveOrchestrator(
            program_handle="acme_empty",
            output_dir=self.root / "out_empty",
            cognitive_client=mock_client,
            memory_store=mem2,
            tactical_executor=MagicMock(),
            autonomous_agent=mock_agent,
            max_deep_escalations_per_program=3,
        )
        with patch("common.check_action_policy", return_value={"allowed": True}):
            orch2.process_signal({"url": "https://static.acme.com", "status_code": 200})
        self.assertEqual(mock_agent.run_agent_on_target.call_count, 0)

        # 3. Verify pre-inference Map runs BEFORE CognitiveClient on Next.js chunks even if AI returned DISCARD (prio=3.2)
        discard_client = MagicMock()
        discard_handoff = MagicMock()
        discard_handoff.allocation_strategy = AllocationStrategy.DISCARD
        discard_handoff.final_priority_score = 3.2
        discard_handoff.confidence_score = 0.7
        discard_handoff.iteration_count = 0
        discard_handoff.summary = "Next.js chunk endpoints mapped"
        discard_handoff.key_findings = ["Next.js app"]
        discard_handoff.trigger_flags = []
        discard_handoff.suggested_next_actions = "Probe /api/admin"
        discard_client.analyze_asset.return_value = discard_handoff

        mock_agent.reset_mock()
        orch3 = RecursiveOrchestrator(
            program_handle="target_demo",
            output_dir=self.root / "out_ln",
            cognitive_client=discard_client,
            memory_store=mem2,
            tactical_executor=MagicMock(),
            autonomous_agent=mock_agent,
            max_deep_escalations_per_program=2,
        )
        with patch("common.check_action_policy", return_value={"allowed": True}), \
             patch("ai.agent_tools.analyze_javascript", return_value={
                 "status": "ok",
                 "endpoints_found": ["/api/v1/users", "/api/v1/admin", "/api/v1/billing", "/api/v1/tokens"],
                 "id_params": ["userId"],
             }):
            orch3.process_signal({
                "url": "https://admin.qa.brand18.example.com",
                "status_code": 200,
                "js_urls": ["https://admin.qa.brand18.example.com/_next/static/chunks/app-123.js"],
            })
        passed_ctx = discard_client.analyze_asset.call_args[0][0]
        self.assertIn("/api/v1/admin", passed_ctx.discovered_endpoints)
        self.assertEqual(mock_agent.run_agent_on_target.call_count, 1)


if __name__ == "__main__":
    unittest.main()
