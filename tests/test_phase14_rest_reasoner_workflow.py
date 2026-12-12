"""Phase 14 tests: Workflow Policy, REST/Protocol Reasoner, State-Machine Mapper, Python Probe, RO SQL Graph & Control Plane."""

import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import common
from ai.agent_tools import TOOL_REGISTRY, dispatch_tool
from ai.critic_gate import CriticGate, CriticVerdict
from ai.memory_store import MemoryStore
from ai.rest_reasoner import infer_endpoints_and_hypotheses
from ai.sandbox_executor import execute_python_probe
from ai.schemas import TriggerFlag
from ai.state_machine_mapper import run_workflow_sequence
from ai.tool_adapters import ToolAdapters
from pipeline.parse_targets import classify_automation


class _MockWorkflowHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        _ = self.rfile.read(length) if length > 0 else b""
        if self.path.startswith("/api/login"):
            body = json.dumps({"auth": {"token": "tok_alpha_99"}, "item": {"id": 777}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/coupon"):
            body = json.dumps({"redeemed": True, "discount": 50}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path.startswith("/api/items/777"):
            body = json.dumps({"id": 777, "owner": "alice", "email": "alice@example.com"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


class TestPhase14RestReasonerWorkflow(unittest.TestCase):
    def test_workflow_probe_policy_tiers(self):
        prog_unknown = {"handle": "u_prog", "automation_policy": "unknown", "recon_mode": "probe", "root_domains": ["example.com"]}
        prog_allowed = {"handle": "a_prog", "automation_policy": "allowed", "recon_mode": "full", "root_domains": ["example.com"]}
        prog_restricted = {"handle": "r_prog", "automation_policy": "restricted", "recon_mode": "probe", "root_domains": ["example.com"]}
        prog_forbidden = {"handle": "f_prog", "automation_policy": "forbidden", "recon_mode": "passive", "root_domains": ["example.com"]}

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ARCHRECON_WORKFLOW_STRICT", None)
            os.environ.pop("ARCHRECON_ALLOW_RESTRICTED_WORKFLOW", None)
            os.environ.pop("ARCHRECON_ALLOW_PROBE_FUZZ", None)

            g_u = common.check_action_policy("workflow_probe", prog=prog_unknown, target_url="https://api.example.com/")
            self.assertTrue(g_u["allowed"])
            self.assertFalse(g_u["dry_run"])
            self.assertEqual(g_u["effective_rps"], 3.0)

            # active_fuzz on unknown remains denied
            g_af = common.check_action_policy("active_fuzz", prog=prog_unknown, target_url="https://api.example.com/")
            self.assertFalse(g_af["allowed"])

            g_a = common.check_action_policy("workflow_probe", prog=prog_allowed, target_url="https://api.example.com/")
            self.assertTrue(g_a["allowed"])

            g_r = common.check_action_policy("workflow_probe", prog=prog_restricted, target_url="https://api.example.com/")
            self.assertFalse(g_r["allowed"])
            self.assertTrue(g_r["dry_run"])

            g_f = common.check_action_policy("workflow_probe", prog=prog_forbidden, target_url="https://api.example.com/")
            self.assertFalse(g_f["allowed"])

            os.environ["ARCHRECON_ALLOW_RESTRICTED_WORKFLOW"] = "1"
            g_r_override = common.check_action_policy("workflow_probe", prog=prog_restricted, target_url="https://api.example.com/")
            self.assertTrue(g_r_override["allowed"])
            os.environ.pop("ARCHRECON_ALLOW_RESTRICTED_WORKFLOW", None)

            os.environ["ARCHRECON_WORKFLOW_STRICT"] = "1"
            g_u_strict = common.check_action_policy("workflow_probe", prog=prog_unknown, target_url="https://api.example.com/")
            self.assertFalse(g_u_strict["allowed"])
            self.assertTrue(g_u_strict["dry_run"])
            os.environ.pop("ARCHRECON_WORKFLOW_STRICT", None)

    def test_rest_reasoner_deterministic_and_scope(self):
        prog = {"handle": "demo", "automation_policy": "unknown", "recon_mode": "probe", "root_domains": ["target.test"]}
        with patch("common.load_program_record", return_value=prog):
            res = infer_endpoints_and_hypotheses(
                base_url="https://api.target.test",
                observed_endpoints=["/api/v2/users/42", "/api/tenants/webhook", "/graphql", "/oauth/authorize"],
                tech_stack=["GraphQL", "gRPC"],
                program_handle="demo",
                use_llm=False,
            )
            self.assertTrue(res["ok"])
            endpoints = {c["endpoint"] for c in res["candidates"]}
            vuln_classes = {c["vuln_class"] for c in res["candidates"]}
            self.assertIn("/api/v1/users/42", endpoints)
            self.assertIn("/api/v2/users/41", endpoints)
            self.assertIn("graphql_batch_aliasing", vuln_classes)
            self.assertIn("grpc_reflection_exposure", vuln_classes)
            self.assertIn("ssrf_callback_probe", vuln_classes)
            self.assertIn("oauth_sso_flow_flaw", vuln_classes)

            oos = infer_endpoints_and_hypotheses(
                base_url="https://evil.invalid",
                observed_endpoints=["/api/v2/users/1"],
                program_handle="demo",
                use_llm=False,
            )
            self.assertTrue(oos.get("blocked"))

    def test_state_machine_mapper_live_sessions_burst_and_gates(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _MockWorkflowHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        base_url = f"http://127.0.0.1:{port}"

        try:
            prog_unknown = {"handle": "wf_demo", "automation_policy": "unknown", "recon_mode": "probe", "root_domains": ["127.0.0.1"], "rate_limit_rps": 3.0}
            prog_restricted = {"handle": "wf_rest", "automation_policy": "restricted", "recon_mode": "probe", "root_domains": ["127.0.0.1"]}

            def _scope_check(url_or_host, prog):
                return ("127.0.0.1" in str(url_or_host)), "in_scope"

            steps = [
                {
                    "name": "login_a",
                    "method": "POST",
                    "path": "/api/login",
                    "session": "session_a",
                    "extract": {"token": "auth.token", "item_id": "item.id"},
                },
                {
                    "name": "read_a",
                    "method": "GET",
                    "path": "/api/items/{{item_id}}",
                    "session": "session_a",
                    "headers": {"Authorization": "Bearer {{token}}"},
                    "when": {"var_exists": "item_id"},
                },
                {
                    "name": "read_b_idor",
                    "method": "GET",
                    "path": "/api/items/{{item_id}}",
                    "session": "session_b",
                    "compare_with": "read_a",
                },
                {
                    "name": "coupon_race",
                    "method": "POST",
                    "path": "/api/coupon",
                    "parallel_burst": 4,
                },
                {
                    "name": "never_runs",
                    "method": "GET",
                    "path": "/api/items/1",
                    "when": {"status_eq": 999},
                },
            ]

            with patch("common.load_program_record", return_value=prog_unknown), \
                 patch("ai.state_machine_mapper.is_host_in_program_scope", side_effect=_scope_check), \
                 patch("ai.state_machine_mapper.time.sleep"):
                res = run_workflow_sequence(
                    base_url=base_url,
                    steps=steps,
                    program_handle="wf_demo",
                    sessions={
                        "session_a": {"headers": {"X-User": "alice"}},
                        "session_b": {"headers": {"X-User": "bob"}},
                    },
                )
            self.assertTrue(res["ok"])
            self.assertTrue(res["live_executed"])
            self.assertEqual(res["requests_sent"], 7)  # 1 + 1 + 1 + 4
            by_name = {r["name"]: r for r in res["results"]}
            self.assertEqual(by_name["read_a"]["status"], 200)
            self.assertGreaterEqual(by_name["read_b_idor"]["diff"]["similarity"], 0.85)
            self.assertEqual(by_name["coupon_race"]["success_2xx_count"], 4)
            self.assertTrue(by_name["never_runs"].get("skipped"))
            anom_types = {a["type"] for a in res["anomalies"]}
            self.assertIn("cross_session_or_state_similarity", anom_types)
            self.assertIn("parallel_burst_multi_success", anom_types)

            # Restricted program returns dry_run without live HTTP calls
            with patch("common.load_program_record", return_value=prog_restricted), \
                 patch("ai.state_machine_mapper.is_host_in_program_scope", side_effect=_scope_check):
                dry = run_workflow_sequence(base_url=base_url, steps=steps, program_handle="wf_rest")
            self.assertTrue(dry["ok"])
            self.assertTrue(dry["dry_run"])
            self.assertFalse(dry["live_executed"])
        finally:
            server.shutdown()
            server.server_close()

    def test_execute_python_probe_and_ro_intelligence_graph(self):
        # 1. Python probe: safe compute + secret redaction + OOS/forbidden gate
        ok_res = execute_python_probe("print('probe_calc', 6 * 7)\nprint('tok=ghp_abcdefghijklmnopqrstuvwxyz123456')")
        self.assertEqual(ok_res["status"], "ok")
        self.assertIn("probe_calc 42", ok_res["stdout"])
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz123456", ok_res["stdout"])

        prog_forb = {"handle": "forb_p", "automation_policy": "forbidden", "recon_mode": "passive", "root_domains": ["example.com"]}
        with patch("common.load_program_record", return_value=prog_forb):
            blocked = execute_python_probe("print('should not run')", program_handle="forb_p", target_url="https://example.com/")
        self.assertEqual(blocked["status"], "blocked")

        # 2. Read-only SQLite intelligence graph query
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "mem.db"
            store = MemoryStore(db_path=db_path)
            store.upsert_program_intel({"handle": "acme", "accepted_vuln_classes": ["idor", "ssrf"], "avg_bounty": 1500.0})
            store.store_asset_intel(
                target_url="https://api.acme.com/v1/users",
                root_domain="acme.com",
                program_handle="acme",
                status_code=200,
                server="nginx",
                tech_stack=["FastAPI"],
                priority_score=8.5,
                summary="Found token ghp_1234567890abcdef1234567890abcdef1234 in endpoint",
                confidence=0.9,
                iteration_count=1,
                endpoints=["/v1/users"],
            )

            ro_ok = store.query_intelligence_graph(
                "SELECT program_handle, root_domain, summary FROM assets WHERE program_handle = 'acme'"
            )
            self.assertTrue(ro_ok["ok"])
            self.assertEqual(ro_ok["row_count"], 1)
            self.assertNotIn("ghp_1234567890abcdef1234567890abcdef1234", ro_ok["rows"][0]["summary"])

            for bad_sql in (
                "DELETE FROM assets",
                "DROP TABLE assets",
                "SELECT * FROM assets; DROP TABLE assets",
                "PRAGMA table_info(assets)",
                "SELECT * FROM assets -- comment",
            ):
                bad_res = store.query_intelligence_graph(bad_sql)
                self.assertFalse(bad_res["ok"])
                self.assertTrue(bad_res.get("blocked"))

    def test_control_plane_tools_flags_and_critic_open_taxonomy(self):
        expected_tools = {
            "get_program_intelligence",
            "analyze_mobile_app",
            "find_fingerprint_clones",
            "search_iac_leaks",
            "search_postman_workspaces",
            "correlate_sourcemaps",
            "infer_rest_endpoints",
            "probe_workflow_sequence",
            "execute_python_probe",
            "query_intelligence_graph",
        }
        self.assertTrue(expected_tools.issubset(set(TOOL_REGISTRY.keys())))
        self.assertEqual(
            {
                TriggerFlag.MOBILE_APP_MINING.value,
                TriggerFlag.FINGERPRINT_CROSS_PIVOT.value,
                TriggerFlag.IAC_CONFIG_SCAN.value,
                TriggerFlag.POSTMAN_API_HUNTER.value,
                TriggerFlag.SOURCEMAP_CROSS_REF.value,
                TriggerFlag.REST_CONVENTION_REASONING.value,
                TriggerFlag.STATE_MACHINE_WORKFLOW.value,
            }.issubset({f.value for f in TriggerFlag}),
            True,
        )

        # Tool dispatch via alias find_similar_targets
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "fp.db"
            MemoryStore(db_path=db_path).record_fingerprint("favicon_mmh3", "-98765", program_handle="alpha", target_url="https://a.example.com")
            alias_res = dispatch_tool("find_similar_targets", {"hash": "-98765", "db_path": str(db_path)})
            self.assertEqual(alias_res["fp_hash"], "-98765")
            self.assertEqual(len(alias_res["local_matches"]), 1)

        # ToolAdapters new TriggerFlag routing (REST convention)
        adapters = ToolAdapters()
        ad_res = adapters.execute_flag("rest_convention_reasoning", "https://api.example.com", context={"discovered_endpoints": ["/api/v2/orders/9"]})
        self.assertEqual(ad_res["status"], "success")
        self.assertIn("/api/v1/orders/9", ad_res["discovered_endpoints"])

        # Open-taxonomy CriticGate deterministic approval when backed by workflow proof
        class _DummyReport:
            verdict = "HIGH"
            summary = "Multi-step state_desync coupon replay confirmed (workflow_verified, race_confirmed, success_2xx_count=4)."
            recommended_title = "Concurrent coupon redemption race in checkout workflow"
            attack_chain = ["POST /api/coupon with parallel_burst=4 returned status 200 four times"]
            vulnerabilities = [
                {
                    "type": "business_logic_coupon_replay",
                    "url": "https://shop.example.com/api/coupon",
                    "evidence": "workflow_verified status 200 x4",
                    "poc_curl": "curl -s -X POST https://shop.example.com/api/coupon -d 'code=SAVE50'",
                }
            ]

        gate = CriticGate()
        observed = [{"tool": "probe_workflow_sequence", "url": "https://shop.example.com/api/coupon", "status_code": 200, "snippet": "success_2xx_count=4"}]
        audit = gate.deterministic_audit(_DummyReport(), observed_evidence=observed)
        self.assertIsNone(audit)

    def test_roe_classifier_distinguishes_report_only_bans_from_tool_bans(self):
        # Report-only prohibitions allow live probe/workflow with human review gate
        self.assertEqual(
            classify_automation(
                "We generally do not accept reports that are simply the output from an automated security scanner. "
                "Feel free to use security scanners, but don't copy-paste their output."
            ),
            "unknown",
        )
        self.assertEqual(
            classify_automation("Do not send reports from automated tools without verifying a working PoC."),
            "unknown",
        )
        # Explicit scanner-execution ban stays strictly forbidden even when followed by N/A notice
        self.assertEqual(
            classify_automation("DO NOT use automated tools or scanners. Reports as such will be closed as N/A."),
            "forbidden",
        )
        # Traffic / rate-limit caveat is classified as restricted (not blanket forbidden)
        self.assertEqual(
            classify_automation("Do not spam forms and rate limit any automated or manual testing to 1 request per second."),
            "restricted",
        )


if __name__ == "__main__":
    unittest.main()
