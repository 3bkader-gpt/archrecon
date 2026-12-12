"""
Comprehensive Phase 7 Tests:
  1. Pillar 1.2 — Structural SimHash, 5-Rung Oracle Verifier & Beast403 TacticalExecutor
     (including live ThreadingHTTPServer traps: soft-200 block, SPA catch-all, home redirect, real bypass).
  2. Pillar 1.1 — Dual-Agent Adversarial Critic Gate & AgentBrain Observed-Evidence Grounding.
"""

import json
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

from ai.agent_loop import AgentBrain, AgentReport, AutonomousAgentOrchestrator
from ai.critic_gate import CriticGate, CriticVerdict
from ai.oracle_verifier import (
    OracleVerdict,
    SAME_ROOM_SIMILARITY,
    build_oracle_set,
    extract_response_features,
    fingerprint_response,
    similarity,
    verify_against_oracles,
)
from ai.tactical_executor import TacticalExecutor


def _fake_resp(status: int, body: str, headers: dict = None):
    m = MagicMock()
    m.status_code = status
    b = body.encode("utf-8")
    m.content = b
    m.text = body
    m.headers = headers or {}
    return m


class _Live403TrapServer:
    """In-process HTTP test fixture modeled after Beast403/mock_target.py."""

    def __init__(self, spa_mode: bool = False):
        self.spa_mode = spa_mode
        spa_mode_flag = spa_mode

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _send(self, code: int, body: str, ctype: str = "text/html"):
                raw = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if spa_mode_flag:
                    if self.path == "/admin":
                        self._send(403, "<html><body><h1>403</h1><p>Blocked</p></body></html>")
                        return
                    self._send(
                        200,
                        '<html><head><title>App</title></head><body><div id="root">Loading SPA...</div>'
                        '<script src="/static/app.js"></script></body></html>',
                    )
                    return

                x_orig = self.headers.get("X-Original-URL", "")
                xff = self.headers.get("X-Forwarded-For", "")

                # Trap 1: Keyword-free soft-200 identical block skeleton when X-Forwarded-For spoofed
                if self.path == "/admin" and xff == "127.0.0.1":
                    self._send(
                        200,
                        '<html><head><title>Perimeter</title></head>'
                        '<body><div class="gate"><h1>Error Gate</h1><p>Rule 9912 triggered</p></div></body></html>',
                    )
                    return

                # Genuine bypass: semicolon path normalization /admin..;/ -> admin dashboard
                if self.path in ("/admin/..;/", "/admin..;/"):
                    self._send(
                        200,
                        '<html><head><title>Internal Admin Console</title></head>'
                        '<body><main><h2>Users Management</h2>'
                        '<table><tr><th>ID</th><th>User</th><th>Role</th></tr>'
                        '<tr><td>1</td><td>alice</td><td>superadmin</td></tr></table>'
                        '<form action="/internal/rotate-keys"><button>Rotate</button></form></main></body></html>',
                    )
                    return

                # Trap 2: X-Original-URL smuggled on / triggers home page on non-smuggling target
                if self.path == "/" and x_orig == "/admin":
                    self._send(200, '<html><head><title>Public Portal</title></head><body><p>Welcome Guest</p></body></html>')
                    return

                if self.path == "/admin":
                    self._send(
                        403,
                        '<html><head><title>Perimeter</title></head>'
                        '<body><div class="gate"><h1>Error Gate</h1><p>Rule 9912 triggered</p></div></body></html>',
                    )
                    return

                if self.path == "/":
                    self._send(200, '<html><head><title>Public Portal</title></head><body><p>Welcome Guest</p></body></html>')
                    return

                self._send(404, '<html><head><title>Missing</title></head><body><p>Not Found</p></body></html>')

            def do_POST(self):
                # Trap 3: POST /admin renders the Public Portal page with 200 OK
                if self.path == "/admin":
                    self._send(200, '<html><head><title>Public Portal</title></head><body><p>Welcome Guest</p></body></html>')
                    return
                self._send(404, "Not found")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return f"http://127.0.0.1:{self.port}"

    def __exit__(self, exc_type, exc, tb):
        self.server.shutdown()
        self.server.server_close()


class TestPhase7CriticAnd403Oracle(unittest.TestCase):
    """Comprehensive tests for Beast403 SimHash Oracle & Dual-Agent CriticGate."""

    # ------------------------------------------------------------------
    # Pillar 1.2: Oracle Verifier & SimHash 403 Bypass Tests
    # ------------------------------------------------------------------

    def test_simhash_ignores_scripts_and_dynamic_timestamps(self):
        page_a = (
            '<html><head><title>Error</title></head>'
            '<body><div class="err"><h1>Gate 403</h1><p>Req ID 10019 at 12:00:01</p></div>'
            '<script>var nonce="aaaa1111";</script></body></html>'
        )
        page_b = (
            '<html><head><title>Error</title></head>'
            '<body><div class="err"><h1>Gate 403</h1><p>Req ID 88992 at 18:45:59</p></div>'
            '<script>var nonce="zzzz9999_extra_script_payload_content";</script></body></html>'
        )
        admin_page = (
            '<html><head><title>Admin Dashboard</title></head>'
            '<body><nav><a href="/users">Users</a><a href="/keys">API Keys</a></nav>'
            '<section><table><tr><td>alice</td><td>admin@corp.internal</td></tr></table>'
            '<form method="POST"><input name="role"/><button>Save</button></form></section></body></html>'
        )

        fa = extract_response_features(_fake_resp(403, page_a))
        fb = extract_response_features(_fake_resp(200, page_b))
        fadmin = extract_response_features(_fake_resp(200, admin_page))

        self.assertGreaterEqual(similarity(fa.struct_hash, fb.struct_hash), SAME_ROOM_SIMILARITY)
        self.assertLess(similarity(fa.struct_hash, fadmin.struct_hash), SAME_ROOM_SIMILARITY)

    def test_verify_against_oracles_rungs(self):
        blocked = _fake_resp(403, '<html><div class="w"><h1>Blocked</h1><p>Ref 442</p></div></html>')
        nf = _fake_resp(404, '<html><section><h2>404</h2><p>Unknown route</p></section></html>')
        pub = _fake_resp(200, '<html><header><nav>Home</nav></header><main><p>Public landing</p></main></html>')

        oracles = build_oracle_set(blocked, [nf, nf, nf], pub)
        self.assertFalse(oracles.is_spa)

        # Rung 1: Soft-200 matching block template
        soft200 = extract_response_features(_fake_resp(200, '<html><div class="w"><h1>Blocked</h1><p>Ref 999</p></div></html>'))
        self.assertEqual(verify_against_oracles(soft200, oracles).verdict, OracleVerdict.BLOCKED)

        # Rung 3: Soft-200 matching 404 structure
        soft404 = extract_response_features(_fake_resp(200, '<html><section><h2>404</h2><p>Unknown route</p></section></html>'))
        self.assertEqual(verify_against_oracles(soft404, oracles).verdict, OracleVerdict.NOT_FOUND)

        # Rung 4: Redirected / rewritten to public home page
        home_dupe = extract_response_features(_fake_resp(200, '<html><header><nav>Home</nav></header><main><p>Public landing</p></main></html>'))
        self.assertEqual(verify_against_oracles(home_dupe, oracles).verdict, OracleVerdict.NOT_FOUND)

        # Rung 5: Genuine distinct admin JSON/HTML payload
        real_admin = extract_response_features(
            _fake_resp(200, '{"users":[{"id":1,"email":"root@corp.internal","role":"superadmin"}],"secret":"ok"}')
        )
        dec = verify_against_oracles(real_admin, oracles)
        self.assertEqual(dec.verdict, OracleVerdict.BYPASS)
        self.assertGreaterEqual(dec.confidence, 0.70)

    def test_live_http_server_rejects_soft200_and_home_traps_finds_real_bypass(self):
        executor = TacticalExecutor(timeout=3.0, rate_limit_delay=0.0)
        with _Live403TrapServer(spa_mode=False) as base:
            res = executor.execute_403_bypass(f"{base}/admin")

        self.assertTrue(res.success, f"Expected real /admin/..;/ bypass to succeed, got: {res}")
        self.assertIn("dot-semicolon", res.discovered_items)
        self.assertIn("--path-as-is", res.poc_curl)
        self.assertNotIn("X-Forwarded-For", res.poc_curl)
        self.assertIn("oracle_conf=", res.evidence)

    def test_live_http_server_rejects_spa_catchall(self):
        executor = TacticalExecutor(timeout=3.0, rate_limit_delay=0.0)
        with _Live403TrapServer(spa_mode=True) as base:
            res = executor.execute_403_bypass(f"{base}/admin")

        self.assertFalse(res.success, f"Expected SPA catch-all to be rejected, got: {res}")

    def test_build_403_mutations_tomcat_gating_and_excludes_options_head(self):
        executor = TacticalExecutor()
        tomcat_resp = _fake_resp(403, "Forbidden", headers={"Server": "Apache-Coyote/1.1"})
        profile = fingerprint_response("https://api.example.com", tomcat_resp)
        self.assertIn("tomcat", profile.tech)

        mutations = executor._build_403_mutations("https://api.example.com/admin/users?v=2", profile)
        methods = {m[2] for m in mutations}
        descs = [m[1] for m in mutations]
        urls = [m[3] for m in mutations]

        self.assertNotIn("OPTIONS", methods)
        self.assertNotIn("HEAD", methods)
        self.assertIn("tomcat jsessionid", descs)
        # Ensure query parameter is preserved cleanly when mutating path
        self.assertTrue(any(";jsessionid=1?v=2" in u for u in urls))

        # Verify nginx skips Java/Tomcat-only matrix probes
        nginx_profile = fingerprint_response("https://api.example.com", _fake_resp(403, "Forbidden", headers={"Server": "nginx"}))
        nginx_descs = [m[1] for m in executor._build_403_mutations("https://api.example.com/admin", nginx_profile)]
        self.assertNotIn("tomcat jsessionid", nginx_descs)

    # ------------------------------------------------------------------
    # Pillar 1.1: Dual-Agent Adversarial Critic Gate Tests
    # ------------------------------------------------------------------

    def test_deterministic_rejects_missing_or_placeholder_poc(self):
        gate = CriticGate(enabled=False)
        for bad_curl in ("", "wget https://t.com/admin", "curl https://t.com/api -H 'Authorization: Bearer <TOKEN>'"):
            rep = AgentReport(
                {
                    "verdict": "HIGH",
                    "summary": "Admin access leaked",
                    "vulnerabilities": [{"type": "Auth Bypass", "url": "https://t.com/admin", "evidence": "200", "poc_curl": bad_curl}],
                    "confidence": 0.9,
                },
                "https://t.com/admin",
                3,
            )
            evaluated = gate.evaluate(rep, run_llm=False)
            self.assertEqual(evaluated.verdict, "NEEDS_PROOF")
            self.assertFalse(evaluated.is_critical)

    def test_deterministic_rejects_common_na_patterns(self):
        gate = CriticGate(enabled=False)
        cases = [
            (
                "header_only",
                "HIGH",
                "Missing X-Frame-Options and Missing Strict-Transport-Security headers on login portal",
                [{"type": "Missing Security Headers", "url": "https://t.com", "evidence": "missing X-Frame-Options", "poc_curl": "curl -I https://t.com"}],
                "FALSE_POSITIVE",
            ),
            (
                "self_xss",
                "HIGH",
                "Self-XSS in user nickname setting via devtools",
                [{"type": "Self-XSS", "url": "https://t.com/me", "evidence": "Self-XSS executes locally", "poc_curl": "curl https://t.com/me"}],
                "FALSE_POSITIVE",
            ),
            (
                "publishable_key",
                "HIGH",
                "Exposed Stripe API key in JS bundle",
                [{"type": "Secret Leak", "url": "https://t.com/app.js", "evidence": "Found pk_live_51H8xFakeKey", "poc_curl": "curl https://t.com/app.js"}],
                "FALSE_POSITIVE",
            ),
            (
                "cors_wildcard",
                "HIGH",
                "CORS misconfiguration allows any origin",
                [{"type": "CORS", "url": "https://t.com/api", "evidence": "Response sets Access-Control-Allow-Origin: *", "poc_curl": "curl -H 'Origin: https://evil.com' https://t.com/api"}],
                "FALSE_POSITIVE",
            ),
            (
                "logout_csrf",
                "MEDIUM",
                "CSRF on logout endpoint",
                [{"type": "CSRF", "url": "https://t.com/logout", "evidence": "No CSRF token on logout form", "poc_curl": "curl -X POST https://t.com/logout"}],
                "FALSE_POSITIVE",
            ),
            (
                "dns_only_ssrf",
                "CRITICAL",
                "Blind SSRF triggered DNS pingback only to interactsh",
                [{"type": "SSRF", "url": "https://t.com/fetch", "evidence": "DNS lookup only recorded", "poc_curl": "curl https://t.com/fetch?u=http://oast.me"}],
                "NEEDS_PROOF",
            ),
            (
                "public_images_dir_listing",
                "MEDIUM",
                "Directory listing enabled on /images folder",
                [{"type": "Directory Listing", "url": "https://t.com/images/", "evidence": "Index of /images shows banner.png", "poc_curl": "curl https://t.com/images/"}],
                "FALSE_POSITIVE",
            ),
        ]
        for label, verdict, summary, vulns, expected in cases:
            with self.subTest(case=label):
                rep = AgentReport({"verdict": verdict, "summary": summary, "vulnerabilities": vulns, "confidence": 0.9}, "https://t.com", 4)
                res = gate.evaluate(rep, run_llm=False)
                self.assertEqual(res.verdict, expected)
                self.assertFalse(res.is_critical)

    def test_deterministic_rejects_theoretical_and_observed_evidence_contradiction(self):
        gate = CriticGate(enabled=False)

        spec_rep = AgentReport(
            {
                "verdict": "HIGH",
                "summary": "Parameter q could allow XSS if filter disabled",
                "vulnerabilities": [{"type": "XSS", "url": "https://t.com/search", "evidence": "Potentially vulnerable input", "poc_curl": "curl https://t.com/search?q=test"}],
                "confidence": 0.85,
            },
            "https://t.com",
            3,
        )
        self.assertEqual(gate.evaluate(spec_rep, run_llm=False).verdict, "NEEDS_PROOF")

        hallucinated = AgentReport(
            {
                "verdict": "HIGH",
                "summary": "Bypassed admin endpoint and returned 200 OK users table",
                "vulnerabilities": [{"type": "Auth Bypass", "url": "https://t.com/secret-admin", "evidence": "Status 200 user dump", "poc_curl": "curl https://t.com/secret-admin"}],
                "confidence": 0.95,
            },
            "https://t.com/secret-admin",
            3,
            observed_evidence=[{"tool": "http_probe", "url": "https://t.com/secret-admin", "status_code": 403, "snippet": "Forbidden"}],
        )
        res = gate.evaluate(hallucinated, run_llm=False)
        self.assertEqual(res.verdict, "FALSE_POSITIVE")
        self.assertIn("403", res.critic_review["failed_checks"][0])

    def test_selective_gotcha_injection_only_matches_relevant_classes(self):
        gate = CriticGate(enabled=True)
        sqli_rep = AgentReport(
            {
                "verdict": "HIGH",
                "summary": "SQL injection in product id parameter via boolean diff",
                "vulnerabilities": [{"type": "SQLi", "url": "https://shop.test/item?id=1", "evidence": "boolean-based diff", "poc_curl": "curl https://shop.test/item?id=1"}],
                "confidence": 0.9,
            },
            "https://shop.test/item",
            4,
        )
        selected = gate.select_gotchas_for_report(sqli_rep)
        self.assertIn("sqli", selected)
        self.assertNotIn("xss", selected)
        self.assertNotIn("cors", selected)

    def test_second_agent_llm_critic_rejects_hallucinated_finding_and_blocks_telegram(self):
        tmpdir = Path(tempfile.mkdtemp(prefix="archrecon_p7_reject_"))
        try:
            def mock_critic_infer(messages, model):
                # Verify Second-Agent receives selective IDOR gotchas & observed evidence
                user_msg = messages[-1]["content"]
                self.assertIn("IDOR / BOLA Gotchas", user_msg)
                return {
                    "choices": [{
                        "message": {
                            "content": json.dumps({
                                "critic_verdict": "FALSE_POSITIVE",
                                "confidence": 0.92,
                                "failed_checks": ["Endpoint serves public creator storefront profile by design (App-Purpose check)"],
                                "attacker_impact": "",
                                "reasoning": "Public profile bio & avatar are intentional public data; no private PII returned.",
                            })
                        }
                    }]
                }

            brain = AgentBrain()
            step = {"i": 0}

            def fake_brain_call(messages):
                step["i"] += 1
                if step["i"] == 1:
                    return {"choices": [{"finish_reason": "tool_calls", "message": {
                        "content": "Checking profile API",
                        "tool_calls": [{"id": "tc1", "type": "function", "function": {"name": "http_probe", "arguments": json.dumps({"url": "https://app.test/api/profile/42"})}}],
                    }}]}
                return {"choices": [{"finish_reason": "stop", "message": {
                    "content": json.dumps({
                        "FINAL_REPORT": {
                            "verdict": "HIGH",
                            "summary": "IDOR exposes profile 42 bio and public username with status 200",
                            "attack_chain": ["GET /api/profile/42 -> 200 OK"],
                            "vulnerabilities": [{"type": "IDOR", "url": "https://app.test/api/profile/42", "evidence": "status 200 returned username", "poc_curl": "curl https://app.test/api/profile/42"}],
                            "confidence": 0.88,
                        }
                    })
                }}]}

            gate = CriticGate(inference_fn=mock_critic_infer)
            orch = AutonomousAgentOrchestrator("testprog", tmpdir, agent_brain=brain, critic_gate=gate)

            with patch.object(brain, "_call_with_fallback", side_effect=fake_brain_call), \
                 patch("ai.agent_loop.dispatch_tool", return_value={"url": "https://app.test/api/profile/42", "status_code": 200, "body_preview": '{"username":"alice","bio":"hi"}'}), \
                 patch("common.tg") as mock_tg:
                report = orch.run_agent_on_target("https://app.test/api/profile/42", {"url": "https://app.test/api/profile/42", "status_code": 200})

            self.assertEqual(report.verdict, "FALSE_POSITIVE")
            self.assertFalse(report.is_critical)
            self.assertFalse(mock_tg.called, "Telegram MUST NOT alert on Critic-rejected FALSE_POSITIVE!")
            md_content = (tmpdir / "ai_recon_report.md").read_text(encoding="utf-8")
            self.assertIn("FALSE_POSITIVE", md_content)
            self.assertIn("App-Purpose", md_content)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_second_agent_llm_critic_confirms_and_dispatches_telegram_with_impact(self):
        tmpdir = Path(tempfile.mkdtemp(prefix="archrecon_p7_confirm_"))
        try:
            def mock_critic_confirm(messages, model):
                return {
                    "choices": [{
                        "message": {
                            "content": json.dumps({
                                "critic_verdict": "CONFIRMED",
                                "confidence": 0.96,
                                "failed_checks": [],
                                "attacker_impact": "Unauthenticated attacker dumps all tenant API keys and email addresses via unauthed admin route.",
                                "reasoning": "Observed tool output confirmed live admin JSON secrets at 200 OK.",
                            })
                        }
                    }]
                }

            brain = AgentBrain()
            step = {"i": 0}

            def fake_brain_call(messages):
                step["i"] += 1
                if step["i"] == 1:
                    return {"choices": [{"finish_reason": "tool_calls", "message": {
                        "content": "Testing admin leak",
                        "tool_calls": [{"id": "tc1", "type": "function", "function": {"name": "http_probe", "arguments": json.dumps({"url": "https://corp.test/api/internal/keys"})}}],
                    }}]}
                return {"choices": [{"finish_reason": "stop", "message": {
                    "content": json.dumps({
                        "FINAL_REPORT": {
                            "verdict": "CRITICAL",
                            "summary": "Unauthenticated internal tenant key dump returned status 200",
                            "attack_chain": ["GET /api/internal/keys -> full secret_token JSON dump"],
                            "vulnerabilities": [{"type": "Broken Access Control", "url": "https://corp.test/api/internal/keys", "evidence": "status 200 leaked secret_token and admin emails", "poc_curl": "curl https://corp.test/api/internal/keys"}],
                            "recommended_bounty_report_title": "Unauthenticated Tenant API Key Dump",
                            "confidence": 0.95,
                        }
                    })
                }}]}

            gate = CriticGate(inference_fn=mock_critic_confirm)
            orch = AutonomousAgentOrchestrator("testprog", tmpdir, agent_brain=brain, critic_gate=gate)

            with patch.object(brain, "_call_with_fallback", side_effect=fake_brain_call), \
                 patch("ai.agent_loop.dispatch_tool", return_value={"url": "https://corp.test/api/internal/keys", "status_code": 200, "body_preview": '{"keys":[{"tenant":"acme","secret_token":"sk_live_999"}]}'}), \
                 patch("common.tg") as mock_tg:
                report = orch.run_agent_on_target("https://corp.test/api/internal/keys", {"url": "https://corp.test/api/internal/keys", "status_code": 200})

            self.assertEqual(report.verdict, "CRITICAL")
            self.assertTrue(report.is_critical)
            self.assertTrue(mock_tg.called)
            sent_msg = mock_tg.call_args[0][0]
            self.assertIn("Attacker Impact:", sent_msg)
            self.assertGreater(len(report.observed_evidence), 0)
            self.assertEqual(report.observed_evidence[0]["status_code"], 200)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
