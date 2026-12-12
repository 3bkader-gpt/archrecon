"""
Comprehensive Phase 8 Tests (Phase 2 Upgrade Plan):
  1. Pillar 2.1 — SecretSieve Engine Integration (multi-provider detection, FP filtering,
     redaction, minified JS single-line chunking, deepdive scan_js/hunt_sourcemap, analyze_javascript).
  2. Pillar 2.2 — Negative Findings Memory (SQLite persistence, query_memory, Critic->Memory loop),
     Smart CORS (OPTIONS + GET + localhost.<rand>.attacker.invalid + ACAC impact),
     App-Purpose Step 1 & Conditional Micro-Playbooks / Chain Escalation.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from ai.agent_loop import AgentBrain, AutonomousAgentOrchestrator
from ai.agent_tools import (
    analyze_javascript,
    check_cors_policy,
    generate_hypothesis,
    query_memory,
)
from ai.critic_gate import CriticGate
from ai.memory_store import MemoryStore
from ai.playbooks import build_agent_briefing_sections, build_targeted_playbooks, detect_playbook_keys
from ai.recursive_orchestrator import RecursiveOrchestrator
from ai.schemas import AIReconHandoff, AllocationStrategy
from ai.secret_scanner import scan_text_for_secrets
from deepdive.deepdive import hunt_sourcemap, scan_js


class TestPhase8SecretSieveMemoryPlaybooks(unittest.TestCase):
    """Comprehensive verification for Phase 2 (SecretSieve, Negative Memory, Smart CORS, Playbooks)."""

    # ------------------------------------------------------------------
    # Pillar 2.1: SecretSieve Engine & JS/SourceMap Scanning
    # ------------------------------------------------------------------

    def test_secretsieve_detects_real_providers_and_redacts(self):
        # Construct multi-provider secrets dynamically to keep test file free of raw literals
        stripe_live = "sk_" + "live_" + "99AbCdEfGhIjKlMnOpQrStUvWxYz1234"
        github_pat = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9"
        sendgrid_k = "SG." + "AbCdEfGhIjKlMnOpQrStUv" + "." + "WxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz012"
        aws_key = "AKIA" + "Q9X7M2K4P8L3N6R5"

        js_payload = f"""
        const billing = "{stripe_live}";
        const repoToken = "{github_pat}";
        const mailKey = "{sendgrid_k}";
        const iamKey = "{aws_key}";
        """
        res = scan_text_for_secrets(js_payload, rel_path="checkout.min.js")
        self.assertEqual(res["engine"], "secretsieve")

        findings = res["findings"]
        providers = {f["provider"] for f in findings}
        self.assertIn("stripe", providers)
        self.assertIn("github", providers)
        self.assertIn("sendgrid", providers)
        self.assertIn("aws", providers)

        # Ensure live Stripe key stays CRITICAL even on .min.js and NO raw secret is stored
        stripe_items = [f for f in findings if f["provider"] == "stripe"]
        self.assertEqual(stripe_items[0]["severity"], "critical")
        for f in findings:
            self.assertNotIn(stripe_live, json.dumps(f))
            self.assertNotIn(github_pat, json.dumps(f))
            self.assertNotIn(sendgrid_k, json.dumps(f))
            self.assertIn("****************", f["redacted"])

    def test_secretsieve_suppresses_false_positives_and_public_stripe_ids(self):
        js_noise = """
        const docsAws = "AKIAIOSFODNN7EXAMPLE";
        const customerId = "cus_P9xK2mL8qR4vT1";
        const productId = "prod_Q7wE3rT5yU9iO2";
        const uuid = "550e8400-e29b-41d4-a716-446655440000";
        const sha256Hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        const apiKey = "placeholder_dummy_value_for_tests";
        const themeColor = "#ffaa33";
        const icon = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ";
        """
        res = scan_text_for_secrets(js_noise, rel_path="noise.js")
        self.assertEqual(len(res["findings"]), 0, f"Unexpected FPs leaked through SecretSieve: {res['findings']}")

    def test_secretsieve_chunks_massive_single_line_minified_bundle(self):
        secret_tok = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2H1"
        padding = "var a=1;console.log(2);" * 6000  # ~138KB single line
        minified_js = f"{padding};const _cfg='{secret_tok}';const x=1;"

        res = scan_text_for_secrets(minified_js, rel_path="main.8f1a2c.js")
        self.assertTrue(
            any(f["provider"] == "github" for f in res["findings"]),
            "Secret buried >130KB into a single minified JS line must still be detected",
        )

    def test_deepdive_scan_js_and_hunt_sourcemap_use_secretsieve(self):
        real_sk = "sk_" + "live_" + "ZzYyXxWwVvUuTtSsRrQqPpOoNnMmLlKk12"
        src_map = json.dumps({
            "sources": ["src/config.ts"],
            "sourcesContent": [
                f"const ep = '/api/v2/admin/export'; const k = '{real_sk}'; const doc = 'AKIAIOSFODNN7EXAMPLE';"
            ],
        }).encode("utf-8")

        scan_res = scan_js(f"fetch('/api/v1/users'); const k = '{real_sk}';", source_name="app.js")
        sec_items = [x for x in scan_res if x["kind"] == "secret"]
        self.assertEqual(len(sec_items), 1)
        self.assertEqual(sec_items[0]["severity"], "critical")
        self.assertNotIn(real_sk, sec_items[0]["value"])

        mock_resp = MagicMock(status_code=200)
        with tempfile.TemporaryDirectory(prefix="archrecon_p8_dd_") as dd_tmp:
            with patch("deepdive.deepdive.DD", Path(dd_tmp)), \
                 patch("deepdive.deepdive.fetch_text", return_value=(mock_resp, src_map)), \
                 patch("deepdive.deepdive.telegram_critical") as mock_dd_tg:
                sm_finding = hunt_sourcemap(
                    "https://cdn.app.test/main.js",
                    b"//# sourceMappingURL=main.js.map",
                    headers={},
                    host="app.test",
                )
        self.assertIsNotNone(sm_finding)
        self.assertEqual(len(sm_finding.get("secrets_in_source", [])), 1)
        self.assertIn("/api/v2/admin/export", sm_finding.get("endpoints_in_source", []))
        self.assertTrue(mock_dd_tg.called)
        self.assertNotIn(real_sk, mock_dd_tg.call_args[0][0])

    def test_analyze_javascript_integrates_secretsieve(self):
        real_npm = "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd"
        js_body = f"""
        const route = '/api/v3/billing';
        const docsExample = 'AKIAIOSFODNN7EXAMPLE';
        const registry = '{real_npm}';
        """
        with patch("requests.get", return_value=MagicMock(text=js_body)):
            res = analyze_javascript("https://app.test/static/billing.js")

        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["engine"], "secretsieve")
        self.assertEqual(len(res["high_entropy_secrets"]), 1)
        self.assertEqual(res["high_entropy_secrets"][0]["provider"], "npm")
        self.assertNotIn(real_npm, json.dumps(res))
        self.assertGreaterEqual(res["suppressed_noise"].get("placeholder", 0), 1)

    # ------------------------------------------------------------------
    # Pillar 2.2: Negative Findings Memory, Smart CORS, App-Purpose & Playbooks
    # ------------------------------------------------------------------

    def test_negative_findings_memory_and_query_memory_and_orchestrator(self):
        tmpdir = Path(tempfile.mkdtemp(prefix="archrecon_p8_negmem_"))
        try:
            db_path = tmpdir / "recon_memory.db"
            mem = MemoryStore(db_path)
            mem.record_negative_finding(
                root_domain="shop.test",
                url="https://api.shop.test/images/",
                vuln_class="directory_listing",
                reason="Public product photos only",
            )
            mem.record_negative_finding(
                root_domain="shop.test",
                url="https://api.shop.test/logout",
                vuln_class="csrf",
                reason="Non-state-changing logout endpoint",
            )

            ctx = mem.retrieve_context_for_target("https://api.shop.test/profile", "shop.test")
            self.assertEqual(len(ctx["negative_findings"]), 2)
            self.assertEqual(ctx["negative_findings"][0]["vuln_class"], "csrf")

            q_res = query_memory(program_handle="shop", db_path=str(db_path), query="logout")
            self.assertEqual(q_res["status"], "ok")
            self.assertGreaterEqual(q_res["negative_count"], 1)
            self.assertIn("https://api.shop.test/logout", json.dumps(q_res["negative_findings"]))

            # Verify RecursiveOrchestrator feeds known negative findings into target analysis context
            mock_client = MagicMock()
            mock_client.analyze_asset.return_value = AIReconHandoff(
                summary="Clean",
                confidence_score=0.7,
                roi_estimation=3.0,
                final_priority_score=3.6,
                allocation_strategy=AllocationStrategy.EXPLORATION,
            )
            orch = RecursiveOrchestrator(
                program_handle="shop",
                output_dir=tmpdir,
                cognitive_client=mock_client,
                memory_store=mem,
            )
            orch.process_signal({"url": "https://api.shop.test/profile", "status_code": 200, "title": "Shop"})
            passed_ctx = mock_client.analyze_asset.call_args[0][0]
            self.assertIn("Known Clean/FP Routes", passed_ctx.internal_context)
            self.assertNotIn("Known Clean/FP Routes", passed_ctx.body_snippet)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_critic_false_positive_persists_to_negative_findings_and_suppresses_retest(self):
        tmpdir = Path(tempfile.mkdtemp(prefix="archrecon_p8_loop_"))
        try:
            def mock_critic_fp(messages, model):
                return {
                    "choices": [{
                        "message": {
                            "content": json.dumps({
                                "critic_verdict": "FALSE_POSITIVE",
                                "confidence": 0.94,
                                "failed_checks": ["Public catalog listing by design"],
                                "attacker_impact": "",
                                "reasoning": "Catalog products endpoint is intentionally unauthenticated.",
                            })
                        }
                    }]
                }

            brain = AgentBrain()
            orch = AutonomousAgentOrchestrator(
                "shopprog",
                tmpdir,
                agent_brain=brain,
                critic_gate=CriticGate(inference_fn=mock_critic_fp),
            )

            with patch.object(
                brain,
                "investigate",
                return_value=MagicMock(
                    target_url="https://api.shopprog.com/v1/catalog",
                    verdict="HIGH",
                    summary="Catalog returned product items",
                    attack_chain=["GET /v1/catalog"],
                    vulnerabilities=[{
                        "type": "Info Disclosure",
                        "url": "https://api.shopprog.com/v1/catalog",
                        "evidence": "status 200 products returned",
                        "poc_curl": "curl https://api.shopprog.com/v1/catalog",
                    }],
                    recommended_title="Catalog disclosure",
                    confidence=0.85,
                    tools_used=["http_probe"],
                    total_steps=2,
                    observed_evidence=[{"tool": "http_probe", "url": "https://api.shopprog.com/v1/catalog", "status_code": 200}],
                    critic_review=None,
                    is_critical=True,
                    to_dict=lambda: {
                        "target_url": "https://api.shopprog.com/v1/catalog",
                        "verdict": "HIGH",
                        "summary": "Catalog returned product items",
                        "vulnerabilities": [{"type": "Info Disclosure", "url": "https://api.shopprog.com/v1/catalog", "poc_curl": "curl https://api.shopprog.com/v1/catalog"}],
                    },
                ),
            ), patch("common.tg"):
                res = orch.run_agent_on_target(
                    "https://api.shopprog.com/v1/catalog",
                    {"url": "https://api.shopprog.com/v1/catalog", "status_code": 200},
                )

            self.assertEqual(res.verdict, "FALSE_POSITIVE")
            mem = MemoryStore(tmpdir / "recon_memory.db")
            negs = mem.get_negative_findings(root_domain="shopprog.com")
            self.assertEqual(len(negs), 1)
            self.assertEqual(negs[0]["url"], "https://api.shopprog.com/v1/catalog")
            self.assertEqual(negs[0]["vuln_class"], "info disclosure")

            # Verify next AgentBrain run receives negative_findings automatically
            with patch.object(brain, "investigate", wraps=brain.investigate) as spy_inv, \
                 patch.object(
                     brain,
                     "_call_with_fallback",
                     return_value={"choices": [{"finish_reason": "stop", "message": {"content": '{"FINAL_REPORT":{"verdict":"INFORMATIONAL","summary":"Skipped FP","vulnerabilities":[],"confidence":0.2}}'}}]},
                 ), patch("common.tg"):
                orch.run_agent_on_target(
                    "https://api.shopprog.com/v1/next",
                    {"url": "https://api.shopprog.com/v1/next", "status_code": 200},
                )
                self.assertIn("negative_findings", spy_inv.call_args.kwargs)
                self.assertEqual(len(spy_inv.call_args.kwargs["negative_findings"]), 1)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_smart_cors_checks_get_and_localhost_attacker_invalid(self):
        def fake_opt(url, headers=None, **kwargs):
            return MagicMock(status_code=204, headers={})

        def fake_get(url, headers=None, **kwargs):
            orig = (headers or {}).get("Origin", "")
            if orig.startswith("http://localhost.") and orig.endswith(".attacker.invalid"):
                return MagicMock(
                    status_code=200,
                    text='{"account_id": 42, "email": "alice@corp.internal", "api_token": "tok_999"}',
                    headers={
                        "Access-Control-Allow-Origin": orig,
                        "Access-Control-Allow-Credentials": "true",
                    },
                )
            return MagicMock(status_code=200, text="{}", headers={})

        with patch("requests.options", side_effect=fake_opt), \
             patch("requests.get", side_effect=fake_get):
            res = check_cors_policy("https://api.corp.internal/me")

        self.assertEqual(res["verdict"], "VULNERABLE")
        self.assertTrue(res["confirmed_get_impact"])
        self.assertTrue(any(".attacker.invalid" in o and o.startswith("http://localhost.") for o in res["tested_origins"]))
        matched = [v for v in res["vulnerabilities"] if v["method"] == "GET"]
        self.assertEqual(len(matched), 1)
        self.assertTrue(matched[0]["response_has_data"])

    def test_conditional_micro_playbooks_app_purpose_and_chain_escalation(self):
        # JWT only injects jwt + cors if /api/ present, not SSRF/GraphQL
        jwt_keys = detect_playbook_keys("https://auth.test/token", {"tech": ["JWT", "Express"]}, ["JWT detected"])
        self.assertIn("jwt", jwt_keys)
        self.assertNotIn("ssrf", jwt_keys)
        self.assertNotIn("graphql", jwt_keys)

        # SSRF webhook + 2 small findings trigger ssrf + chain_escalation
        ssrf_keys = detect_playbook_keys(
            "https://app.test/hook?webhook=https://example.org",
            {"tech": ["Node.js"]},
            ["Self-XSS in bio", "CSRF on settings"],
        )
        self.assertIn("ssrf", ssrf_keys)
        self.assertIn("chain_escalation", ssrf_keys)

        briefing = build_agent_briefing_sections(
            "https://app.test/hook?webhook=1",
            {"tech": ["Node.js"]},
            existing_findings=["Self-XSS in bio", "CSRF on settings"],
            negative_findings=[{"url": "https://app.test/images", "vuln_class": "dir_listing", "reason": "public images"}],
        )
        self.assertIn("APP PURPOSE & TRUST BOUNDARY", briefing)
        self.assertIn("KNOWN NEGATIVE FINDINGS", briefing)
        self.assertIn("SSRF MICRO-PLAYBOOK", briefing)
        self.assertIn("CHAIN ESCALATION HINT", briefing)

        hyp = generate_hypothesis(
            "https://app.test/oauth/authorize?redirect_uri=https://app.test/cb",
            ["Open redirect on /redir", "CORS origin reflection"],
        )
        vectors = {h["attack_vector"] for h in hyp["hypotheses"]}
        self.assertIn("ssrf_internal_read", vectors)
        self.assertIn("cors_origin_bypass", vectors)
        self.assertIn("chain_escalation", vectors)


if __name__ == "__main__":
    unittest.main()
