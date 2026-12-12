import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import common
from ai import playbooks, vuln_testers
from ai.oracle_verifier import TargetProfile
from ai.tactical_executor import TacticalExecutor
from deepdive import iac_hunter
from pipeline import arch_dfd


class TestArchHunterBridge(unittest.TestCase):
    def test_compress_hypothesis_report_deduplicates_and_prioritizes_focused(self):
        raw = {
            "session_id": "demo",
            "summary": {
                "total_nodes": 50,
                "total_edges": 120,
                "total_boundaries": 100,
                "total_hypotheses": 103,
            },
            "hypotheses": [
                {
                    "mechanism": "PARSER_DIFFERENTIAL",
                    "mechanism_label": "Trust Boundary: Parser",
                    "rationale": "Parser transition: cloudflare -> nginx",
                    "confidence_tier": 2,
                    "risk_score": 0.75,
                    "confidence_score": 0.6,
                    "skill_reference": "skills/infrastructure/parser_differential_abuse.md",
                    "path_node_ids": [f"https://cdn{i}.example.com" for i in range(25)],
                }
                for _ in range(30)
            ] + [
                {
                    "mechanism": "ENV_PARITY_DRIFT",
                    "mechanism_label": "Staging/Preview -> Prod Identity Parity Gap",
                    "rationale": "Staging environment detected sharing identity infrastructure",
                    "confidence_tier": 2,
                    "risk_score": 0.75,
                    "confidence_score": 0.5,
                    "skill_reference": "skills/auth_logic/shadow_api_exploitation.md",
                    "path_node_ids": ["https://sso-staging.example.com:443"],
                },
            ],
        }
        compact = arch_dfd.compress_hypothesis_report(raw, top_k=10)
        hyps = compact["hypotheses"]
        self.assertEqual(len(hyps), 2)
        self.assertEqual(hyps[0]["mechanism"], "ENV_PARITY_DRIFT")
        self.assertEqual(hyps[1]["occurrences"], 30)

        hits = arch_dfd.get_host_dfd_insights(compact, "https://sso-staging.example.com/v2/login")
        self.assertTrue(any(h["mechanism"] == "ENV_PARITY_DRIFT" and h["specificity"] == "focused" for h in hits))

    def test_live_runtime_binary_executes_when_present(self):
        rt = arch_dfd.find_runtime_command()
        if rt is None:
            self.skipTest("archhunter-runtime binary and go toolchain unavailable")

        with tempfile.TemporaryDirectory(prefix="arch_dfd_test_") as tmp:
            tmp_dir = Path(tmp)
            sig_file = tmp_dir / "signals.jsonl"
            sig_rows = [
                {"url": "https://api-staging.demo.com:8443", "status_code": 200, "server": "cloudflare", "tech": ["GraphQL", "HTTP/2"]},
                {"url": "https://origin-api.demo.com:80", "status_code": 200, "server": "nginx", "tech": ["HTTP/1.1"]},
            ]
            sig_file.write_text("\n".join(json.dumps(r) for r in sig_rows) + "\n", encoding="utf-8")

            res = arch_dfd.run_archhunter_dfd(sig_file, tmp_dir / "dfd", "demo-prog", timeout=30)
            self.assertTrue((tmp_dir / "dfd" / "HypothesisReport.json").is_file())
            self.assertTrue((tmp_dir / "dfd" / "dfd_compact.json").is_file())
            self.assertGreaterEqual(res["summary"]["total_nodes"], 2)
            self.assertGreaterEqual(len(res["hypotheses"]), 1)

    def test_skill_bridge_loads_excerpts_and_blocks_traversal(self):
        self.assertEqual(playbooks.load_archhunter_skill_excerpt("../../etc/passwd"), "")
        self.assertEqual(playbooks.load_archhunter_skill_excerpt("/etc/passwd"), "")
        self.assertEqual(playbooks.load_archhunter_skill_excerpt("skills/auth_logic/../secret.txt"), "")

        if playbooks.resolve_archhunter_skills_dir() is None:
            self.skipTest("ArchHunter skills directory not found on disk")

        excerpt = playbooks.load_archhunter_skill_excerpt("skills/auth_logic/oauth_sso_integrity.md", max_chars=800)
        self.assertTrue(len(excerpt) > 50)

        sig = {
            "url": "https://admin-acceptance.example.com",
            "status_code": 200,
            "cookie_issues": ["cookie_missing_httponly_samesite_none"],
            "redirect_host": "sso.examplepilot.com",
            "dfd_hypotheses": [{"mechanism": "ENV_PARITY_DRIFT", "skill_reference": "skills/auth_logic/shadow_api_exploitation.md"}],
        }
        refs = playbooks.select_archhunter_skill_refs(sig["url"], sig, sig["dfd_hypotheses"])
        self.assertIn("skills/auth_logic/shadow_api_exploitation.md", refs)
        self.assertIn("skills/auth_logic/oauth_sso_integrity.md", refs)

        brief = playbooks.build_agent_briefing_sections(sig["url"], signals=sig)
        self.assertIn("ARCHHUNTER MECHANISM STRATEGY", brief)

    def test_phase16_identity_signals_trigger_identity_flows_in_go_binary(self):
        rt = arch_dfd.find_runtime_command()
        if rt is None:
            self.skipTest("archhunter-runtime binary and go toolchain unavailable")

        with tempfile.TemporaryDirectory(prefix="arch_dfd_id_") as tmp:
            tmp_dir = Path(tmp)
            sig_file = tmp_dir / "signals.jsonl"
            sig_rows = [
                {
                    "url": "https://admin-vnext.demo.com:8443",
                    "status_code": 200,
                    "server": "envoy",
                    "redirect_host": "sso.example.com",
                    "intel_headers": {"tracing_tags": ["x-b3-traceid"], "env_clues": ["acceptance"]},
                    "auth_surface": {
                        "form_actions": ["/v2/login"],
                        "oauth_links": ["https://sso.example.com/oauth2/authorize"],
                        "has_csrf": False,
                    },
                },
                {
                    "url": "https://sso.example.com/oauth2/authorize",
                    "status_code": 200,
                    "server": "nginx",
                    "cookie_issues": ["missing_httponly", "missing_samesite"],
                    "cookie_analysis": {"session_cookies": ["DEMO_SID"]},
                },
            ]
            sig_file.write_text("\n".join(json.dumps(r) for r in sig_rows) + "\n", encoding="utf-8")

            res = arch_dfd.run_archhunter_dfd(sig_file, tmp_dir / "dfd", "demo-id", timeout=30)
            mechs = {h.get("mechanism") for h in res.get("hypotheses", [])}
            self.assertIn("IDENTITY_LEAK", mechs)

    def test_wordlists_loaded_in_403_mutations_and_vuln_testers(self):
        hdrs = common.load_archhunter_wordlist("auth_bypass_headers.txt", limit=20)
        self.assertGreater(len(hdrs), 5)

        ex = TacticalExecutor()
        nginx_profile = TargetProfile(base_url="https://api.example.com/admin", tech=["nginx"])
        muts = ex._build_403_mutations("https://api.example.com/admin", nginx_profile)
        self.assertGreater(len(muts), 35)
        self.assertTrue(any(m[1].startswith("wl ") for m in muts))
        self.assertFalse(any("jsessionid" in m[3] for m in muts))
        self.assertFalse(any(m[2] in ("OPTIONS", "HEAD") for m in muts))

        def fake_get(url, **kwargs):
            r = MagicMock()
            if "user_id=1" in url:
                r.status_code = 200
                r.text = '{"id":1,"email":"alice@example.com","role":"user"}' + (" " * 120)
            elif "user_id=9999999" in url:
                r.status_code = 404
                r.text = '{"error":"not found"}'
            else:
                r.status_code = 200
                r.text = "{}"
            return r

        with patch("ai.vuln_testers.check_action_policy", return_value={"allowed": True, "effective_rps": 50.0}), \
             patch("ai.vuln_testers.requests.get", side_effect=fake_get):
            res = vuln_testers.audit_idor_mass_assignment(
                "https://api.example.com/v1/profile",
                param_limit=3,
                field_limit=5,
            )
        self.assertEqual(res["status"], "ok")
        self.assertGreaterEqual(len(res["mass_assignment_candidates"]), 5)
        self.assertTrue(any(d["param"] == "user_id" for d in res["differentials"]))

    def test_expanded_skill_routing_matches_catalog(self):
        cases = [
            ({"url": "https://cdn.example.com", "headers": {"x-cache": "HIT from Varnish"}}, "skills/state_management/cache_attacks.md"),
            ({"url": "https://api.example.com", "server": "cloudflare", "status_code": 429}, "skills/state_management/rate_limiting_evasion.md"),
            ({"url": "https://ws.example.com/socket.io/", "tech": ["WebSocket"]}, "skills/state_management/websocket_state_abuse.md"),
            ({"url": "https://ai.example.com/rag/query", "tech": ["LangChain", "OpenAI"]}, "skills/emerging/llm_rag_privesc.md"),
            ({"url": "https://s3-proxy.example.com", "headers": {"access-control-allow-origin": "*"}}, "skills/state_management/cors_regex_bypass.md"),
        ]
        skills_dir = playbooks.resolve_archhunter_skills_dir()
        for sig, expected in cases:
            refs = playbooks.select_archhunter_skill_refs(sig["url"], sig)
            self.assertIn(expected, refs)
            if skills_dir is not None:
                excerpt = playbooks.load_archhunter_skill_excerpt(expected, max_chars=200)
                self.assertTrue(len(excerpt) > 0, f"Missing skill excerpt for {expected}")

    def test_resolve_origin_candidate_spf_and_error_leak(self):
        ex = TacticalExecutor()

        def fake_spf_req(method, url, headers=None, **kwargs):
            r = MagicMock()
            if "203.0.113.42" in url and headers and headers.get("Host") == "edge.acme.org":
                r.status_code = 200
                r.text = "Welcome to Acme Admin Portal"
                r.headers = {}
                return r
            r.status_code = 404
            r.text = "Not Found"
            r.headers = {}
            return r

        ex.session.request = MagicMock(side_effect=fake_spf_req)
        res_spf = ex.resolve_origin_candidate("https://edge.acme.org", spf_ips=["203.0.113.42"])
        self.assertTrue(res_spf.success)
        self.assertIn("203.0.113.42", res_spf.discovered_items)

        def fake_leak_req(method, url, headers=None, **kwargs):
            r = MagicMock()
            if headers and str(headers.get("Host", "")).endswith(".invalid"):
                r.status_code = 502
                r.text = "Proxy error connecting upstream 10.24.18.9:8080 (backend.internal)"
                r.headers = {}
                return r
            r.status_code = 404
            r.text = "Not Found"
            r.headers = {}
            return r

        ex.session.request = MagicMock(side_effect=fake_leak_req)
        res_leak = ex.resolve_origin_candidate("https://edge.acme.org", spf_ips=[])
        self.assertTrue(res_leak.success)
        self.assertIn("10.24.18.9", res_leak.discovered_items)
        self.assertIn("backend.internal", res_leak.discovered_items)

    def test_probe_cloud_bucket_metadata_classifications(self):
        def fake_bucket_get(url, **kwargs):
            r = MagicMock()
            if "public-assets" in url:
                r.status_code = 200
                r.text = "<ListBucketResult><Name>public-assets</Name></ListBucketResult>"
                r.headers = {"x-amz-bucket-region": "us-east-1", "x-amz-request-id": "REQ1"}
            elif "private-logs" in url:
                r.status_code = 403
                r.text = "<Error><Code>AccessDenied</Code></Error>"
                r.headers = {"x-amz-bucket-region": "eu-west-1", "x-amz-request-id": "REQ2"}
            else:
                r.status_code = 404
                r.text = "<Error><Code>NoSuchBucket</Code></Error>"
                r.headers = {}
            return r

        with patch("deepdive.iac_hunter.requests.get", side_effect=fake_bucket_get):
            out = iac_hunter.probe_cloud_bucket_metadata([
                "s3://public-assets",
                "https://private-logs.s3.amazonaws.com/",
                "https://dangling-bucket.s3.amazonaws.com/",
            ])

        by_target = {item["target"]: item for item in out}
        self.assertEqual(by_target["s3://public-assets"]["classification"], "open_listing")
        self.assertEqual(by_target["s3://public-assets"]["region"], "us-east-1")
        self.assertEqual(by_target["https://private-logs.s3.amazonaws.com/"]["classification"], "exists_private")
        self.assertEqual(by_target["https://private-logs.s3.amazonaws.com/"]["region"], "eu-west-1")
        self.assertEqual(by_target["https://dangling-bucket.s3.amazonaws.com/"]["classification"], "unclaimed_takeover_candidate")


if __name__ == "__main__":
    unittest.main(verbosity=2)
