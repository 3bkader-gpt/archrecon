"""
Comprehensive Phase 9 Tests (Phase 3 Upgrade Plan):
  1. Pillar 3.1 — Fast Hot Watch (`--hot-only`), passive APIs (`crt.sh` / `certspotter`),
     smart `content_hash` + filtered `js_urls_diff`, scoped state preservation, Hot Watch TG gatekeeper.
  2. Pillar 3.2 — Dual-Tier Model Routing (`triage` vs `deep` @ priority >= 7.0), flexible
     OpenAI-compatible providers (`GLM`, `DeepSeek`, `OpenRouter`, `Ollama`, `RunPod`),
     `CognitiveClient`, `AgentBrain`, `CriticGate`, `rank_targets`, and `RecursiveOrchestrator`.
  3. Pillar 3.3 — `reports_ready/` Draft Generator (`write/SKILL.md` + `ai-slop.md`),
     Critic-CONFIRMED gating, CVSS 3.1 Base-only math, scope verification, zero-slop audit.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from ai.agent_loop import AgentBrain, AgentReport, AutonomousAgentOrchestrator
from ai.cognitive_client import (
    CognitiveClient,
    DEEP_PRIORITY_THRESHOLD,
    normalize_openai_endpoint,
    resolve_tier_config,
)
from ai.critic_gate import CriticGate
from ai.recursive_orchestrator import RecursiveOrchestrator
from ai.report_drafts import (
    audit_report_for_ai_slop,
    compute_cvss31_base,
    generate_critic_verified_draft,
    infer_cvss31_assessment,
    verify_asset_in_scope,
)
from ai.schemas import AllocationStrategy, TargetAssetContext
from notify.tg import evaluate_alert_gatekeeper
import pipeline.diff_monitor as diff_monitor
import pipeline.rank_targets as rank_targets
import pipeline.recon as recon


class TestPhase9HotWatchRoutingDrafts(unittest.TestCase):
    """Comprehensive verification for Phase 3 (Hot Watch, Dual-Tier Routing, Report Drafts)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="archrecon_p9_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------------
    # Pillar 3.1: Passive APIs, Smart Content Hash, JS Diff, --hot-only
    # ------------------------------------------------------------------

    def test_passive_apis_crtsh_and_certspotter(self):
        crt_resp = MagicMock(
            status_code=200,
            text="ok",
        )
        crt_resp.json.return_value = [
            {"name_value": "*.api.acme.test\nstaging.acme.test", "common_name": "acme.test"},
            {"name_value": "unrelated.evil.com", "common_name": "evil.com"},
        ]
        cs_resp = MagicMock(status_code=200, text="ok")
        cs_resp.json.return_value = [
            {"dns_names": ["dev.acme.test", "*.portal.acme.test", "attacker.org"]},
        ]

        with patch("pipeline.recon.requests.get", side_effect=[crt_resp, cs_resp]):
            s_crt = recon.fetch_passive_crtsh("acme.test")
            s_cs = recon.fetch_passive_certspotter("acme.test")

        self.assertEqual(s_crt, {"api.acme.test", "staging.acme.test", "acme.test"})
        self.assertEqual(s_cs, {"dev.acme.test", "portal.acme.test"})

        with patch("pipeline.recon.requests.get", side_effect=RuntimeError("network down")):
            self.assertEqual(recon.fetch_passive_crtsh("acme.test"), set())
            self.assertEqual(recon.fetch_passive_certspotter("acme.test"), set())

    def test_smart_content_hash_and_js_diff_filters_noise(self):
        html_a = (
            '<html><head><meta name="csrf-token" content="tok_aaa111">'
            '<script nonce="n_111111" src="/static/app.v1.js"></script>'
            '<script src="https://www.googletagmanager.com/gtm.js?id=GTM-XYZ"></script>'
            '</head><body>Generated 2026-11-13T10:00:00Z epoch 1794567890 Welcome</body></html>'
        )
        html_b_noisy_only = (
            '<html><head><meta name="csrf-token" content="tok_bbb222">'
            '<script nonce="n_999999" src="/static/app.v1.js"></script>'
            '<script src="https://www.googletagmanager.com/gtm.js?id=GTM-XYZ"></script>'
            '</head><body>Generated 2026-11-14T22:15:30Z epoch 1794650000 Welcome</body></html>'
        )
        html_c_real_deploy = (
            '<html><head><script src="/static/app.v1.js"></script>'
            '<script src="/static/admin.chunk.99f1.js"></script></head>'
            '<body>New Feature Console Deployed</body></html>'
        )

        self.assertEqual(
            recon.compute_smart_content_hash(html_a),
            recon.compute_smart_content_hash(html_b_noisy_only),
        )
        self.assertNotEqual(
            recon.compute_smart_content_hash(html_a),
            recon.compute_smart_content_hash(html_c_real_deploy),
        )

        old = {
            "https://app.acme.test": {
                "url": "https://app.acme.test",
                "program": "acme",
                "status_code": 200,
                "title": "App",
                "tech": ["React"],
                "content_hash": recon.compute_smart_content_hash(html_a),
                "js_urls": recon.extract_js_urls_from_html(html_a, "https://app.acme.test"),
            }
        }
        current = {
            "https://app.acme.test": {
                "url": "https://app.acme.test",
                "program": "acme",
                "status_code": 200,
                "title": "App",
                "tech": ["React"],
                "content_hash": recon.compute_smart_content_hash(html_c_real_deploy),
                "js_urls": [
                    "https://app.acme.test/static/app.v1.js",
                    "https://app.acme.test/static/admin.chunk.99f1.js",
                    "https://www.google-analytics.com/analytics.js",
                ],
            }
        }
        changes = diff_monitor.diff(current, old)
        types = {c["type"] for c in changes}
        self.assertIn("js_urls_diff", types)
        self.assertIn("content_hash_change", types)
        js_evt = next(c for c in changes if c["type"] == "js_urls_diff")
        self.assertIn("admin.chunk.99f1.js", json.dumps(js_evt))
        self.assertNotIn("google-analytics.com", json.dumps(js_evt))

    def test_hot_only_selection_fresh_hosts_and_scoped_state_preserve(self):
        targets = [
            {"handle": "vdp_giant", "offers_bounties": False, "recon_mode": "full", "priority": 99.0, "root_domains": ["vdp.org"]},
            {"handle": "paid_passive", "offers_bounties": True, "recon_mode": "passive", "priority": 95.0, "root_domains": ["pp.com"]},
            {"handle": "paid_top1", "offers_bounties": True, "recon_mode": "full", "priority": 88.0, "max_bounty": 10000, "root_domains": ["top1.com"]},
            {"handle": "paid_top2", "offers_bounties": True, "recon_mode": "probe", "priority": 72.0, "max_bounty": 3000, "root_domains": ["top2.com"]},
        ]
        hot = recon.select_hot_paid_programs(targets, count=2)
        self.assertEqual([t["handle"] for t in hot], ["paid_top1", "paid_top2"])

        # recon_program(hot_only=True, ai_recursive=True) analyzes ONLY newly discovered fresh live hosts
        recon_root = self.tmp / "recon"
        state_dir = self.tmp / "state"
        out_dir = self.tmp / "out"
        recon_root.mkdir(parents=True)
        state_dir.mkdir(parents=True)
        out_dir.mkdir(parents=True)

        pdir = recon_root / "paid_top1"
        pdir.mkdir(parents=True)
        (pdir / "signals.jsonl").write_text(
            json.dumps({"url": "https://old.top1.com", "status_code": 200, "program": "paid_top1"}) + "\n",
            encoding="utf-8",
        )

        prog = {
            "handle": "paid_top1",
            "recon_mode": "full",
            "automation_policy": "allowed",
            "max_bounty": 10000,
            "root_domains": ["top1.com"],
        }
        mock_orch = MagicMock()
        with patch.object(recon, "RECON", recon_root), \
             patch.object(recon, "STATE", state_dir), \
             patch.object(recon, "run_subdomain_discovery", return_value={"old.top1.com", "brandnew.top1.com"}), \
             patch.object(recon, "probe", return_value=[
                 {"url": "https://old.top1.com", "status_code": 200, "program": "paid_top1", "content_hash": "1111", "js_urls": []},
                 {"url": "https://brandnew.top1.com", "status_code": 200, "program": "paid_top1", "content_hash": "2222", "js_urls": []},
             ]), \
             patch("ai.recursive_orchestrator.RecursiveOrchestrator", return_value=mock_orch):
            res = recon.recon_program(prog, ai_recursive=True, hot_only=True)

        self.assertEqual(res["fresh"], 1)
        self.assertEqual(mock_orch.process_signal.call_count, 1)
        self.assertEqual(mock_orch.process_signal.call_args[0][0]["url"], "https://brandnew.top1.com")

        # diff_monitor --hot-only --notify preserves untouched programs in state.json & uses Hot Watch alert
        (out_dir / "targets.jsonl").write_text(
            "\n".join(json.dumps(t) for t in targets) + "\n", encoding="utf-8"
        )
        p2dir = recon_root / "paid_top2"
        p2dir.mkdir(parents=True)
        (p2dir / "signals.jsonl").write_text(
            json.dumps({"url": "https://api.top2.com", "status_code": 200, "program": "paid_top2"}) + "\n",
            encoding="utf-8",
        )
        state_file = state_dir / "state.json"
        state_file.write_text(json.dumps({
            "https://old.top1.com": {"url": "https://old.top1.com", "program": "paid_top1", "status_code": 200},
            "https://untouched.otherprog.org": {"url": "https://untouched.otherprog.org", "program": "other_390", "status_code": 200},
        }), encoding="utf-8")

        sent_tg = []
        with patch.object(diff_monitor, "RECON", recon_root), \
             patch.object(diff_monitor, "OUT", out_dir), \
             patch.object(diff_monitor, "STATE_FILE", state_file), \
             patch("notify.tg.STATE_DIR", state_dir), \
             patch("notify.tg.CACHE_FILE", state_dir / "sent_alerts_cache.json"), \
             patch("notify.tg.send_telegram_payload", side_effect=lambda txt: sent_tg.append(txt) or True), \
             patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "1:t", "TELEGRAM_CHAT_ID": "2"}), \
             patch.object(sys, "argv", ["diff_monitor.py", "--hot-only", "--notify"]):
            diff_monitor.main()

        saved_state = json.loads(state_file.read_text(encoding="utf-8"))
        self.assertIn("https://untouched.otherprog.org", saved_state)
        self.assertIn("https://brandnew.top1.com", saved_state)
        self.assertEqual(len(sent_tg), 1)
        self.assertIn("ArchRecon Hot Watch", sent_tg[0])
        self.assertIn("brandnew.top1.com", sent_tg[0])
        # Verify Gatekeeper still rejects regular Diff noise while allowing Hot Watch
        self.assertFalse(evaluate_alert_gatekeeper("🔎 <b>ArchRecon Diff</b> — 3 change(s)", {"mode": "critical_only"})[0])
        self.assertTrue(evaluate_alert_gatekeeper("⚡ <b>ArchRecon Hot Watch</b> — 1 fresh live/JS change(s)", {"mode": "critical_only"})[0])

    # ------------------------------------------------------------------
    # Pillar 3.2: Dual-Tier Model Routing + OpenAI-Compatible Providers
    # ------------------------------------------------------------------

    def test_dual_tier_endpoint_normalization_and_providers(self):
        self.assertEqual(normalize_openai_endpoint("openrouter"), "https://openrouter.ai/api/v1/chat/completions")
        self.assertEqual(normalize_openai_endpoint("deepseek"), "https://api.deepseek.com/v1/chat/completions")
        self.assertEqual(normalize_openai_endpoint("glm"), "https://open.bigmodel.cn/api/paas/v4/chat/completions")
        self.assertEqual(normalize_openai_endpoint("ollama"), "http://127.0.0.1:11434/v1/chat/completions")
        self.assertEqual(
            normalize_openai_endpoint("https://pod123-8000.proxy.runpod.net"),
            "https://pod123-8000.proxy.runpod.net/v1/chat/completions",
        )
        self.assertEqual(
            normalize_openai_endpoint("https://openrouter.ai/api/v1/"),
            "https://openrouter.ai/api/v1/chat/completions",
        )

        with patch.dict(os.environ, {
            "ARCHRECON_AI_TRIAGE_MODEL": "google/gemini-2.0-flash-exp:free",
            "ARCHRECON_AI_TRIAGE_BASE_URL": "openrouter",
            "OPENROUTER_API_KEY": "sk-or-triage-123",
            "ARCHRECON_AI_DEEP_MODEL": "deepseek-reasoner",
            "ARCHRECON_AI_DEEP_BASE_URL": "deepseek",
            "DEEPSEEK_API_KEY": "sk-ds-deep-456",
        }, clear=False):
            t_cfg = resolve_tier_config("triage")
            d_cfg = resolve_tier_config("deep")
            self.assertEqual(t_cfg["model"], "google/gemini-2.0-flash-exp:free")
            self.assertEqual(t_cfg["api_key"], "sk-or-triage-123")
            self.assertEqual(d_cfg["model"], "deepseek-reasoner")
            self.assertEqual(d_cfg["base_url"], "https://api.deepseek.com/v1/chat/completions")
            self.assertEqual(d_cfg["api_key"], "sk-ds-deep-456")

            # Ensure AgentBrain & CriticGate pick up the deep tier automatically
            brain = AgentBrain()
            gate = CriticGate()
            self.assertEqual(brain.primary_model, "deepseek-reasoner")
            self.assertEqual(brain.base_url, "https://api.deepseek.com/v1/chat/completions")
            self.assertEqual(brain.api_key, "sk-ds-deep-456")
            self.assertEqual(gate.base_url, "https://api.deepseek.com/v1/chat/completions")
            self.assertEqual(gate.api_key, "sk-ds-deep-456")

    def test_dual_tier_priority_routing_in_client_orchestrator_and_rank_targets(self):
        with patch.dict(os.environ, {
            "ARCHRECON_AI_TRIAGE_MODEL": "glm-4-flash-free",
            "ARCHRECON_AI_TRIAGE_BASE_URL": "http://127.0.0.1:11434/v1",
            "ARCHRECON_AI_DEEP_MODEL": "deepseek-chat-pro",
            "ARCHRECON_AI_DEEP_BASE_URL": "https://api.deepseek.com",
            "DEEPSEEK_API_KEY": "sk-ds-test",
        }, clear=False):
            client = CognitiveClient()
            called_models = []

            def fake_stream(model, system_text, user_text, api_key):
                called_models.append((model, client._active_endpoint_url, api_key))
                return json.dumps({
                    "summary": "Low surface",
                    "key_findings": [],
                    "confidence_score": 0.8,
                    "signal_metrics": {"js_entropy": 2.0, "api_surface": 2.0, "exposure": 2.0, "tech_complexity": 2.0},
                    "roi_estimation": 2.0,
                    "final_priority_score": 2.0,
                    "trigger_flags": [],
                    "suggested_next_actions": "none",
                })

            client._stream_completion = fake_stream

            # Initial pass -> triage tier
            low_ctx = TargetAssetContext(target_url="https://static.acme.test", status_code=200)
            low_handoff = client.analyze_asset(low_ctx)
            self.assertEqual(client.last_used_tier, "triage")
            self.assertEqual(called_models[0][0], "glm-4-flash-free")
            self.assertEqual(called_models[0][1], "http://127.0.0.1:11434/v1/chat/completions")
            self.assertLess(low_handoff.final_priority_score, DEEP_PRIORITY_THRESHOLD)

            # Deep escalation pass (priority >= 7.0 or iteration > 0) -> deep tier
            high_ctx = TargetAssetContext(target_url="https://admin.acme.test", status_code=200, iteration_count=1)
            client.analyze_asset(high_ctx)
            self.assertEqual(client.last_used_tier, "deep")
            self.assertEqual(called_models[1][0], "deepseek-chat-pro")
            self.assertEqual(called_models[1][1], "https://api.deepseek.com/v1/chat/completions")
            self.assertEqual(called_models[1][2], "sk-ds-test")

            # Verify rank_targets detects triage_tier cleanly
            self.assertEqual(rank_targets.llm_available(), "triage_tier")

            # Verify RecursiveOrchestrator does NOT invoke deep AgentBrain when priority < 7.0
            mock_agent = MagicMock()
            orch = RecursiveOrchestrator(
                program_handle="acme",
                output_dir=self.tmp / "orch",
                cognitive_client=client,
                autonomous_agent=mock_agent,
            )
            orch.process_signal({"url": "https://static.acme.test", "status_code": 200})
            mock_agent.run_agent_on_target.assert_not_called()

    # ------------------------------------------------------------------
    # Pillar 3.3: Critic-Gated Ready Drafts + CVSS 3.1 + Zero Slop
    # ------------------------------------------------------------------

    def test_cvss31_calculator_and_scope_verification(self):
        # Known CVSS 3.1 vector: AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N == 6.1 Medium
        score, sev, vec = compute_cvss31_base({"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"})
        self.assertEqual(score, 6.1)
        self.assertEqual(sev, "Medium")
        self.assertEqual(vec, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")

        # Auth header present -> PR must be L (not blind PR:N)
        auth_rep = AgentReport(
            data={
                "verdict": "HIGH",
                "summary": "Horizontal IDOR returning private account PII.",
                "vulnerabilities": [{
                    "type": "IDOR",
                    "url": "https://api.acme.test/v1/users/102",
                    "evidence": "200 OK email=bob@acme.test",
                    "poc_curl": "curl -H 'Authorization: Bearer token123' https://api.acme.test/v1/users/102",
                }],
            },
            target_url="https://api.acme.test",
            steps_taken=3,
            critic_review={"verdict": "CONFIRMED", "attacker_impact": "Read other user emails."},
        )
        assess = infer_cvss31_assessment(auth_rep)
        self.assertEqual(assess["metrics"]["PR"], "L")
        self.assertNotIn("/E:", assess["vector"])
        self.assertNotIn("/CR:", assess["vector"])

        # Scope check
        tfile = self.tmp / "targets.jsonl"
        tfile.write_text(json.dumps({
            "handle": "acme",
            "wildcards": ["*.acme.test"],
            "root_domains": ["acme.test"],
            "urls": [],
            "offers_bounties": True,
            "automation_policy": "allowed",
            "max_bounty": 5000,
        }) + "\n", encoding="utf-8")
        self.assertEqual(verify_asset_in_scope("https://api.acme.test/v1", "acme", tfile)["status"], "IN_SCOPE")
        self.assertEqual(verify_asset_in_scope("https://evil.other.com/x", "acme", tfile)["status"], "OUT_OF_SCOPE_WARNING")

    def test_report_drafts_generated_only_when_critic_confirmed_and_slop_free(self):
        tfile = self.tmp / "targets.jsonl"
        tfile.write_text(json.dumps({
            "handle": "acme",
            "wildcards": ["*.acme.test"],
            "root_domains": ["acme.test"],
            "urls": [],
            "offers_bounties": True,
            "automation_policy": "allowed",
            "max_bounty": 7500,
        }) + "\n", encoding="utf-8")

        # 1. FALSE_POSITIVE or NEEDS_PROOF -> NO draft generated
        fp_rep = AgentReport(
            data={
                "verdict": "FALSE_POSITIVE",
                "summary": "Public asset folder listing",
                "vulnerabilities": [{"type": "Directory Listing", "url": "https://cdn.acme.test/img/", "evidence": "200", "poc_curl": "curl https://cdn.acme.test/img/"}],
            },
            target_url="https://cdn.acme.test/img/",
            steps_taken=2,
            critic_review={"verdict": "FALSE_POSITIVE"},
        )
        self.assertIsNone(generate_critic_verified_draft(fp_rep, "acme", self.tmp / "prog_fp", targets_file=tfile))
        self.assertFalse((self.tmp / "prog_fp" / "reports_ready").exists())

        # 2. Orchestrator + Critic CONFIRMED -> reports_ready/<slug>.md created & zero slop
        def mock_critic_confirm(messages, model):
            return {
                "choices": [{
                    "message": {
                        "content": json.dumps({
                            "critic_verdict": "CONFIRMED",
                            "confidence": 0.96,
                            "failed_checks": [],
                            "attacker_impact": "Unauthenticated attacker read internal admin configuration and API keys at /admin..;/config.",
                            "reasoning": "Observed HTTP 200 JSON admin secrets distinct from 403 block page.",
                        })
                    }
                }]
            }

        mock_brain = MagicMock()
        mock_brain.investigate.return_value = AgentReport(
            data={
                "verdict": "HIGH",
                "summary": "Path normalization 403 bypass at /admin..;/config exposes internal environment secrets (CWE-284). This could potentially grant admin access.",
                "attack_chain": [
                    "Sent baseline GET https://api.acme.test/admin/config and received 403 Forbidden.",
                    "Tested semicolon path normalization GET https://api.acme.test/admin..;/config and received HTTP 200 internal config.",
                ],
                "vulnerabilities": [{
                    "type": "403 Path Normalization Auth Bypass",
                    "url": "https://api.acme.test/admin..;/config",
                    "evidence": "HTTP 200 {\"internal_jwt_issuer\":\"auth.acme.internal\"}",
                    "poc_curl": "curl -sS https://api.acme.test/admin..;/config",
                }],
                "recommended_bounty_report_title": "403 Path Normalization Auth Bypass in /admin..;/config",
                "confidence": 0.95,
                "tools_used": ["http_probe", "test_403_bypass"],
            },
            target_url="https://api.acme.test/admin..;/config",
            steps_taken=3,
            observed_evidence=[{
                "tool": "http_probe",
                "url": "https://api.acme.test/admin..;/config",
                "status_code": 200,
                "content_type": "application/json",
                "snippet": '{"internal_jwt_issuer":"auth.acme.internal","admin_route":"/internal/users"}',
            }],
        )

        prog_dir = self.tmp / "acme"
        orch = AutonomousAgentOrchestrator(
            program_handle="acme",
            output_dir=prog_dir,
            agent_brain=mock_brain,
            critic_gate=CriticGate(inference_fn=mock_critic_confirm),
        )
        with patch("ai.report_drafts.OUT", self.tmp), patch("common.tg"):
            rep = orch.run_agent_on_target(
                target_url="https://api.acme.test/admin..;/config",
                signals={"url": "https://api.acme.test/admin..;/config", "status_code": 403, "tech": ["Nginx"]},
                priority_score=8.7,
            )

        self.assertIsNotNone(rep.draft_path)
        draft_file = Path(rep.draft_path)
        self.assertTrue(draft_file.exists())
        self.assertEqual(draft_file.parent.name, "reports_ready")

        content = draft_file.read_text(encoding="utf-8")
        for sec in ("## 1. Description", "## 2. Vulnerability discovery", "## 3. Proof of Concept (PoC)", "## 4. Exploitation", "## 5. Impact"):
            self.assertIn(sec, content)
        self.assertIn("IN_SCOPE", content)
        self.assertIn("CVSS:3.1/", content)
        self.assertIn("curl -sS https://api.acme.test/admin..;/config", content)
        self.assertIn("internal_jwt_issuer", content)
        self.assertNotIn("CWE-284", content.split("## 1. Description")[1].split("## 2.")[0])

        # Verify zero AI-slop flags remain
        slop = audit_report_for_ai_slop(content, title=rep.recommended_title)
        self.assertEqual(slop, [], f"Unexpected AI slop flags: {slop}")

    def test_scripts_overnight_hot_only_and_lf_endings(self):
        root = Path(__file__).resolve().parent.parent
        overnight_bytes = (root / "scripts" / "overnight.sh").read_bytes()
        hot_watch_bytes = (root / "scripts" / "hot_watch.sh").read_bytes()
        self.assertIn(b"--hot-only", overnight_bytes)
        self.assertIn(b"hot_watch.sh", hot_watch_bytes)
        self.assertNotIn(b"\r\n", overnight_bytes)
        self.assertNotIn(b"\r\n", hot_watch_bytes)

    def test_transient_outage_502_alert_and_single_retry(self):
        import ai.cognitive_client as cc

        cf_html = (
            "HTTP 502: <!DOCTYPE html>\n"
            "<!--[if lt IE 7]> <html class=\"no-js ie6 oldie\" lang=\"en-US\"> <![endif]-->\n"
            "<head><title>api.openai.com | 502: Bad gateway</title></head><body>Cloudflare</body>"
        )
        summary = cc.summarize_inference_error(cf_html)
        self.assertIn("HTTP 502", summary)
        self.assertIn("502: Bad gateway", summary)
        self.assertNotIn("<!DOCTYPE", summary)
        self.assertTrue(cc.is_transient_provider_error(cf_html))
        self.assertTrue(cc.is_gateway_outage_error(cf_html))
        self.assertFalse(cc.is_transient_provider_error("HTTP 402: insufficient_quota"))

        sent_msgs = []
        cc._LAST_OUTAGE_ALERT_TS = 0.0
        with patch("common.tg", side_effect=lambda m: sent_msgs.append(m)), patch("common.log"):
            cc.alert_inference_outage("cognitive_client.analyze_asset", cf_html, min_interval_s=0.0)
        self.assertEqual(len(sent_msgs), 1)
        self.assertIn("transient outage", sent_msgs[0].lower())
        self.assertIn("NOT exhausted", sent_msgs[0])
        self.assertNotIn("Provision a fresh key", sent_msgs[0])
        self.assertNotIn("<!DOCTYPE", sent_msgs[0])

        # Actual quota exhaustion still tells the operator to provision a key
        sent_msgs.clear()
        cc._LAST_OUTAGE_ALERT_TS = 0.0
        with patch("common.tg", side_effect=lambda m: sent_msgs.append(m)), patch("common.log"):
            cc.alert_inference_outage("cognitive_client.analyze_asset", "HTTP 402: insufficient_quota", min_interval_s=0.0)
        self.assertEqual(len(sent_msgs), 1)
        self.assertIn("Provision a fresh key", sent_msgs[0])

        # Single retry recovers transparently from a transient 502 HTML blip
        resp_502 = MagicMock(status_code=502, text="<!DOCTYPE html><title>502 Bad Gateway</title>")
        resp_200 = MagicMock(status_code=200)
        resp_200.iter_lines.return_value = [
            b'data: {"choices":[{"delta":{"content":"ok"}}]}',
            b"data: [DONE]",
        ]
        client = CognitiveClient(base_url="openai")
        with patch("ai.cognitive_client.requests.post", side_effect=[resp_502, resp_200]) as mock_post, \
             patch("ai.cognitive_client.time.sleep"):
            out = client._stream_completion("gpt-4o-mini", "sys", "usr", "sk_test_key")
        self.assertEqual(out, "ok")
        self.assertEqual(mock_post.call_count, 2)

    def test_probe_watchdog_preserves_partial_signals(self):
        import io
        import threading

        outdir = self.tmp / "probe_wd"
        outdir.mkdir(parents=True)
        prog = {
            "handle": "wd_prog",
            "recon_mode": "probe",
            "automation_policy": "allowed",
            "root_domains": ["wd.test"],
        }

        class _FakeProc:
            def __init__(self):
                self._terminated = threading.Event()
                self.killed = False
                self._r, self._w = os.pipe()
                os.write(
                    self._w,
                    (json.dumps({
                        "url": "https://app.wd.test",
                        "status_code": 200,
                        "title": "OK",
                        "host": "app.wd.test",
                    }) + "\n").encode("utf-8"),
                )
                self.stdout = os.fdopen(self._r, "r", encoding="utf-8")

            def terminate(self):
                if not self._terminated.is_set():
                    self._terminated.set()
                    try:
                        os.close(self._w)
                    except OSError:
                        pass

            def kill(self):
                self.killed = True
                self.terminate()

            def wait(self, timeout=None):
                return 0

        fake_proc = _FakeProc()
        with patch.object(recon, "which", return_value="httpx"), \
             patch.object(recon, "check_action_policy", return_value={"allowed": True, "effective_rps": 50}), \
             patch.object(recon.subprocess, "Popen", return_value=fake_proc):
            signals = recon.probe(["app.wd.test"], prog, outdir, max_duration=1)

        self.assertEqual(len(signals), 1)
        self.assertEqual(signals[0]["url"], "https://app.wd.test")
        self.assertIn("https://app.wd.test", (outdir / "alive.txt").read_text(encoding="utf-8"))
        self.assertIn("https://app.wd.test", (outdir / "httpx_raw.jsonl").read_text(encoding="utf-8"))

        overnight_text = (Path(__file__).resolve().parents[1] / "scripts" / "overnight.sh").read_text(encoding="utf-8")
        self.assertIn("HOT_RECON_TIMEOUT", overnight_text)
        self.assertIn("skipping hot_watch", overnight_text)

    def test_429_adaptive_backoff_and_concurrency_governor(self):
        import threading
        import time as _time
        from unittest.mock import MagicMock, patch
        import ai.cognitive_client as cognitive_client

        cognitive_client._LLM_RATE_LIMITER.reset()
        self.assertTrue(cognitive_client.is_rate_limit_error("HTTP 429 Too Many Requests"))
        self.assertFalse(cognitive_client.is_rate_limit_error("HTTP 502 Bad Gateway"))

        r429_header = MagicMock(status_code=429, headers={"Retry-After": "1.5"}, text="rate limited")
        r429_plain = MagicMock(status_code=429, headers={}, text="too many requests")
        r200 = MagicMock(status_code=200, headers={}, text="ok")

        sleep_calls = []
        with patch.object(cognitive_client.requests, "post", side_effect=[r429_header, r429_plain, r200]) as mock_post, \
             patch.object(cognitive_client.time, "sleep", side_effect=lambda s: sleep_calls.append(s)):
            resp = cognitive_client.post_chat_with_transient_retry(
                "https://api.example.invalid/v1/chat/completions",
                {"Authorization": "Bearer test"},
                {"model": "test", "messages": []},
                max_rate_limit_retries=3,
                rate_limit_base_delay_s=2.0,
                max_rate_limit_delay_s=10.0,
            )

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(mock_post.call_count, 3)
        self.assertEqual(len(sleep_calls), 2)
        self.assertGreaterEqual(sleep_calls[0], 1.5)
        self.assertGreaterEqual(sleep_calls[1], 4.0)

        limiter = cognitive_client._AdaptiveRateLimiter(max_concurrent=1, base_interval_s=0.0, max_cooldown_s=10.0)
        limiter.record_rate_limit(2.0)
        self.assertGreater(limiter._cooldown_until, _time.monotonic())
        limiter.record_success()
        limiter.reset()

        active = 0
        max_active = 0
        lock = threading.Lock()

        def worker():
            nonlocal active, max_active
            with limiter.slot(respect_pacing=False):
                with lock:
                    active += 1
                    max_active = max(max_active, active)
                _time.sleep(0.02)
                with lock:
                    active -= 1

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(max_active, 1)

    def test_rank_targets_root_asset_dedup_and_program_cap(self):
        from pipeline import rank_targets

        rows = [
            {"program": "@example-bounty", "url": "https://admin-vnext.brand02.example.com:443", "score": 95, "reasons": ["admin"]},
            {"program": "@example-bounty", "url": "http://admin-vnext.brand02.example.com:80", "score": 94, "reasons": ["admin"]},
            {"program": "@example-bounty", "url": "https://admin-vnext.brand02.example.com:8443", "score": 93, "reasons": ["admin"]},
            {"program": "@example-bounty", "url": "https://sso.brand02.example.com", "score": 90, "reasons": ["sso"]},
            {"program": "@example-bounty", "url": "https://api.brand02.example.com", "score": 88, "reasons": ["api"]},
            {"program": "@example-bounty", "url": "https://portal.brand02.example.com", "score": 86, "reasons": ["portal"]},
            {"program": "@example-bounty", "url": "https://dev.brand02.example.com", "score": 85, "reasons": ["dev"]},
            {"program": "@shopify", "url": "https://s1.shopify.com", "score": 84, "reasons": ["staging"]},
            {"program": "@shopify", "url": "https://s2.shopify.com", "score": 83, "reasons": ["staging"]},
            {"program": "@shopify", "url": "https://s3.shopify.com", "score": 82, "reasons": ["staging"]},
            {"program": "@shopify", "url": "https://s4.shopify.com", "score": 81, "reasons": ["staging"]},
            {"program": "@shopify", "url": "https://s5.shopify.com", "score": 80, "reasons": ["staging"]},
            {"program": "@github", "url": "https://g1.github.com", "score": 75, "reasons": ["internal"]},
            {"program": "@github", "url": "https://g2.github.com", "score": 74, "reasons": ["internal"]},
        ]

        selected = rank_targets.select_diverse_top_targets(rows, top_n=10, max_per_program=4, dedup_host=True)
        self.assertEqual(len(selected), 10)
        urls = [r["url"] for r in selected]
        self.assertIn("https://admin-vnext.brand02.example.com:443", urls)
        self.assertNotIn("http://admin-vnext.brand02.example.com:80", urls)
        self.assertNotIn("https://admin-vnext.brand02.example.com:8443", urls)
        self.assertTrue(any("alt-port" in reason for reason in selected[0]["reasons"]))

        counts = {}
        for r in selected:
            counts[r["program"]] = counts.get(r["program"], 0) + 1
        self.assertEqual(counts["@example-bounty"], 4)
        self.assertEqual(counts["@shopify"], 4)
        self.assertEqual(counts["@github"], 2)

        single_prog = [
            {"program": "@only", "url": f"https://h{i}.example.com", "score": 90 - i, "reasons": []}
            for i in range(6)
        ]
        filled = rank_targets.select_diverse_top_targets(single_prog, top_n=5, max_per_program=2, dedup_host=True)
        self.assertEqual(len(filled), 5)

    def test_passive_cookie_headers_redirect_and_auth_surface_enrichment(self):
        from unittest.mock import MagicMock, patch
        from pipeline import fingerprint_hunter, rank_targets, recon

        hdr_cookies = {
            "Set-Cookie": (
                "XSRF-TOKEN=tok1; Path=/; Secure, "
                "SSOV2_SID=abc123; Expires=Wed, 15 Nov 2026 12:00:00 GMT; Max-Age=31536000; Secure; SameSite=None"
            )
        }
        cookie_res = fingerprint_hunter.analyze_set_cookie_headers(hdr_cookies, "https://sso.otherpilot.com/v2/login")
        self.assertEqual(cookie_res.get("session_cookies"), ["SSOV2_SID"])
        self.assertIn("cookie_missing_httponly", cookie_res.get("issues", []))
        self.assertIn("cookie_missing_httponly_samesite_none", cookie_res.get("issues", []))
        self.assertIn("cookie_long_ttl", cookie_res.get("issues", []))

        intel_res = fingerprint_hunter.extract_intelligence_headers({
            "X-Regional-Id": "ue1-stage-sso-0eec0d98ba88",
            "X-B3-TraceId": "deadbeef1234",
            "X-Accept-Rewrite": "true",
            "CF-Ray": "ignored-noise",
        })
        self.assertIn("b3_zipkin_tracing", intel_res.get("tracing_tags", []))
        self.assertIn("stage", intel_res.get("env_clues", []))
        self.assertTrue(any("X-Regional-Id" in h for h in intel_res.get("env_headers", [])))

        html_doc = """
        <html><head><title>Login</title></head><body>
          <form action="/v2/login/options" method="post">
            <input type="hidden" name="_csrf" value="abc"/>
            <input type="text" name="username"/>
          </form>
          <a href="/v2/forgot/loginid">Forgot?</a>
          <a href="https://accounts.google.com/o/oauth2/auth?redirect_uri=https://sso.otherpilot.com/cb">Google</a>
        </body></html>
        """
        auth_res = fingerprint_hunter.extract_auth_surface_from_html(html_doc, "https://sso.otherpilot.com/v2/login")
        self.assertIn("/v2/login/options", auth_res.get("enum_candidates", []))
        self.assertIn("/v2/forgot/loginid", auth_res.get("enum_candidates", []))
        self.assertTrue(auth_res.get("has_csrf"))
        self.assertTrue(any("accounts.google.com" in u for u in auth_res.get("oauth_links", [])))

        fake_resp = MagicMock()
        fake_resp.url = "https://sso.otherpilot.com/v2/login"
        fake_resp.text = html_doc
        fake_resp.headers = {
            "Server": "nginx",
            "Content-Type": "text/html",
            "X-Regional-Id": "ue1-stage-sso-0eec0d",
            "X-B3-TraceId": "12345678",
            "Set-Cookie": hdr_cookies["Set-Cookie"],
        }
        fake_resp.raw = None
        fake_resp.history = []

        sig = {"url": "https://admin.example.com", "status_code": 200, "title": "Login", "content_type": "text/html", "tech": ["Zipkin"]}
        prog = {"handle": "@demo", "in_scope_targets": ["*.example.com"], "out_of_scope_targets": [], "headers": []}

        with patch("ai.stealth_http.stealth_get", return_value=fake_resp), \
             patch.object(fingerprint_hunter, "fetch_favicon_hash", return_value=None):
            recon.enrich_signals_snapshot([sig], prog)

        self.assertEqual(sig.get("redirect_host"), "sso.otherpilot.com")
        self.assertFalse(sig.get("redirect_in_scope"))
        self.assertIn("cookie_missing_httponly_samesite_none", sig.get("cookie_issues", []))

        sc, reasons = rank_targets.score_signal(sig)
        self.assertGreater(sc, 20)
        self.assertIn("cookie:no-httponly+samesite-none", reasons)
        self.assertIn("redir:sso.otherpilot.com(check-scope)", reasons)
        self.assertIn("trace:b3-zipkin", reasons)
        self.assertIn("auth:enum-surface", reasons)

    def test_tactical_executor_zipkin_probes_and_catchall_rejection(self):
        from unittest.mock import MagicMock
        from ai.tactical_executor import TacticalExecutor

        ex = TacticalExecutor.__new__(TacticalExecutor)
        ex.timeout = 5
        ex.program_record = {"automation_policy": "allowed"}

        def fake_safe_req(method, url, **kwargs):
            r = MagicMock()
            if url.endswith("/zipkin/api/v2/services"):
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r.text = '["sso-service","auth-api"]'
            else:
                # HTML catch-all redirect page on all other paths
                r.status_code = 200
                r.headers = {"Content-Type": "text/html"}
                r.text = '<!DOCTYPE html><html><title>Login</title><body>"_links" actuator</body></html>'
            return r

        ex._safe_request = fake_safe_req
        ex._is_block_page = lambda resp: False
        res = ex.probe_sensitive_surface("https://api-dev.example.com:8443")
        self.assertTrue(res.success)
        self.assertEqual(len(res.discovered_items), 1)
        self.assertIn("Zipkin Services API", res.discovered_items[0])

    def test_fp_classifier_penalizes_redirects_zt_walls_dead_edges_clones_and_keeps_real_surface(self):
        from pipeline import rank_targets

        apex_sig = {
            "url": "https://www.acme.com:443",
            "status_code": 200,
            "title": "Acme Corp Home",
            "content_length": 45000,
            "content_hash": "deadbeef12345678",
            "root_domain": "acme.com",
        }
        dup_hosts = [
            {
                "url": f"https://rand{i}.acme.com:443",
                "status_code": 200,
                "title": "Acme Default Catchall",
                "content_length": 12000,
                "root_domain": "acme.com",
            }
            for i in range(5)
        ]
        baseline = rank_targets.build_program_baseline([apex_sig] + dup_hosts)

        prod_redir = {
            "url": "http://cpanel.acme.com:80",
            "final_url": "https://www.acme.com/",
            "status_code": 200,
            "title": "Acme Corp Home",
            "root_domain": "acme.com",
        }
        zt_wall = {
            "url": "http://agile-staging.acme.com:80",
            "final_url": "https://acme.cloudflareaccess.com/cdn-cgi/access/login/agile-staging.acme.com",
            "status_code": 200,
            "title": "Sign in ・ Cloudflare Access",
            "root_domain": "acme.com",
        }
        dead_530 = {
            "url": "https://api-dev.acme.com:8443",
            "status_code": 530,
            "cname": ["api-dev.acme.com.cdn.cloudflare.net"],
            "root_domain": "acme.com",
        }
        dead_fastly = {
            "url": "http://admin.acme.com:80",
            "status_code": 500,
            "title": "Fastly error: unknown domain admin.acme.com",
            "root_domain": "acme.com",
        }
        takeover_heroku = {
            "url": "http://legacy-admin.acme.com:80",
            "status_code": 404,
            "title": "No such app",
            "cname": ["legacy-admin-acme.herokuapp.com"],
            "root_domain": "acme.com",
        }
        prod_clone = {
            "url": "https://dev-portal.acme.com:443",
            "status_code": 200,
            "title": "Acme Corp Home",
            "content_length": 45100,
            "content_hash": "deadbeef12345678",
            "root_domain": "acme.com",
        }
        thin_js = {
            "url": "https://beta.commerce.acme.com:443",
            "status_code": 200,
            "title": "Acme Retired",
            "content_length": 1446,
            "thin_js_redirect": True,
            "root_domain": "acme.com",
        }
        real_stage = {
            "url": "https://www.stage.acme.com:443",
            "final_url": "https://www.stage.acme.com:443/",
            "status_code": 200,
            "title": "Acme Staging Portal",
            "content_type": "application/json",
            "tech": ["GraphQL"],
            "js_urls": ["https://www.stage.acme.com/a.js", "https://www.stage.acme.com/b.js", "https://www.stage.acme.com/c.js"],
            "auth_surface": {"form_actions": ["/v2/login"], "enum_candidates": ["/v2/forgot"]},
            "root_domain": "acme.com",
        }
        stage_sso = {
            "url": "http://admin-acceptance.acme.com:8080",
            "final_url": "https://sso.acmepilot.com/v2/login",
            "status_code": 200,
            "title": "Acme Login",
            "root_domain": "acme.com",
        }

        for fp_sig, expected_flag in (
            (prod_redir, "prod_redirect"),
            (zt_wall, "zero_trust_sso_wall"),
            (dead_530, "dead_cdn_edge"),
            (dead_fastly, "dead_cdn_edge"),
            (prod_clone, "prod_clone"),
            (thin_js, "thin_js_redirect"),
            (dup_hosts[0], "wildcard_catchall"),
        ):
            sc, _, meta = rank_targets.score_signal_with_meta(fp_sig, prog_baseline=baseline)
            self.assertIn(expected_flag, meta["flags"], f"Expected {expected_flag} on {fp_sig['url']}, got {meta}")
            self.assertTrue(meta["exclude_ai"], f"Expected exclude_ai=True for {fp_sig['url']}")

        sc_takeover, r_to, meta_to = rank_targets.score_signal_with_meta(takeover_heroku, prog_baseline=baseline)
        self.assertIn("takeover_candidate", meta_to["flags"])
        self.assertIn("takeover-candidate", r_to)

        sc_real, r_real, meta_real = rank_targets.score_signal_with_meta(real_stage, prog_baseline=baseline)
        sc_zt, _, _ = rank_targets.score_signal_with_meta(zt_wall, prog_baseline=baseline)
        sc_redir, _, _ = rank_targets.score_signal_with_meta(prod_redir, prog_baseline=baseline)
        self.assertFalse(meta_real["exclude_ai"])
        self.assertIn("env:stage", r_real)
        self.assertIn("surface:graphql", r_real)
        self.assertIn("surface:auth-form", r_real)
        self.assertGreater(sc_real, sc_zt + 50)
        self.assertGreater(sc_real, sc_redir + 50)

        sc_sso, r_sso, meta_sso = rank_targets.score_signal_with_meta(stage_sso, prog_baseline=baseline)
        self.assertFalse(meta_sso["exclude_ai"])
        self.assertTrue(any("stage-sso-target(sso.acmepilot.com)" == r for r in r_sso))
        self.assertGreater(sc_sso, 40)

    def test_deepdive_load_ranked_filters_programs_before_slicing_and_drops_fp(self):
        import tempfile
        from pathlib import Path
        from deepdive import deepdive

        with tempfile.TemporaryDirectory(prefix="dd_rank_") as tmp:
            out_dir = Path(tmp)
            pot = out_dir / "potential.jsonl"
            rows = [
                {"program": "noisy_prog", "url": f"https://h{i}.noisy.com", "score": 200 - i}
                for i in range(10)
            ] + [
                {"program": "target", "url": "https://cpanel.target.example", "score": 95, "fp_flags": ["prod_redirect"]},
                {"program": "target", "url": "https://www.stage.target.example", "score": 90, "fp_flags": []},
                {"program": "target", "url": "http://www.stage.target.example", "score": 88, "fp_flags": []},
                {"program": "target", "url": "https://api.stage.target.example", "score": 85, "fp_flags": []},
            ]
            pot.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            with patch.object(deepdive, "OUT", out_dir):
                selected = deepdive.load_ranked(top=2, handles={"target"})

            urls = [r["url"] for r in selected]
            self.assertEqual(urls, ["https://www.stage.target.example", "https://api.stage.target.example"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
