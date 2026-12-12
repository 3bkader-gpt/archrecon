"""
Tests for Phase 16 — AI-to-AI Closed-Loop Field-Verification & Reward/Penalty Calibration.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Synthetic Stripe-shaped value for redaction tests. Not a real key.
STRIPE_TEST_KEY = "sk_" + "live_" + "secretToken1234567890abcd"

from ai.agent_loop import AgentBrain, AgentReport, AutonomousAgentOrchestrator
from ai.critic_gate import CriticGate
from ai.feedback_loop import (
    _deduplicate_response_clones,
    apply_signal_calibration,
    build_verifier_prompt,
    compute_finding_id,
    export_pending_queue,
    extract_feedback_signal_tags,
    submit_field_verdict,
    submit_verdict_batch,
)
from ai.memory_store import MemoryStore
from ai.recursive_orchestrator import RecursiveOrchestrator
from ai.schemas import AIReconHandoff, AllocationStrategy, SignalMetrics
import common
from pipeline import feedback as feedback_cli
from pipeline.rank_targets import classify_target_quality, score_signal_with_meta


class TestPhase16FeedbackLoop(unittest.TestCase):
    def setUp(self):
        self.tmp_ctx = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp_ctx.name)
        self.state_dir = self.root / "run" / "state"
        self.recon_dir = self.root / "run" / "recon"
        self.out_dir = self.root / "run" / "out"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.recon_dir.mkdir(parents=True, exist_ok=True)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / "recon_memory.db"
        self.prev_env = os.environ.get("ARCHRECON_HOME")
        os.environ["ARCHRECON_HOME"] = str(self.root)

    def tearDown(self):
        if self.prev_env is None:
            os.environ.pop("ARCHRECON_HOME", None)
        else:
            os.environ["ARCHRECON_HOME"] = self.prev_env
        self.tmp_ctx.cleanup()

    def test_verdict_validation_enforces_evidence_reasons_and_redaction(self):
        with self.assertRaises(ValueError):
            submit_field_verdict(
                {
                    "finding_id": "ag_0001",
                    "program_handle": "acme",
                    "target_url": "https://api.acme.com/v1/users",
                    "vuln_class": "idor",
                    "outcome": "confirmed_bounty",
                    "field_evidence": "ok",
                },
                memory_db_path=self.db_path,
                recon_dir=self.recon_dir,
                out_dir=self.out_dir,
            )

        with self.assertRaises(ValueError):
            submit_field_verdict(
                {
                    "finding_id": "ag_0002",
                    "program_handle": "acme",
                    "target_url": "https://shop.acme.com/products",
                    "vuln_class": "info_disclosure",
                    "outcome": "intended_public_behavior",
                    "failure_reason": "",
                },
                memory_db_path=self.db_path,
                recon_dir=self.recon_dir,
                out_dir=self.out_dir,
            )

        blocked = submit_field_verdict(
            {
                "finding_id": "ag_0003",
                "program_handle": "acme",
                "target_url": "https://admin.acme.com/login",
                "vuln_class": "auth_bypass",
                "outcome": "inconclusive_blocked",
            },
            memory_db_path=self.db_path,
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
        )
        self.assertEqual(blocked["reward"], 0)

        saved = submit_field_verdict(
            {
                "finding_id": "ag_0004",
                "program_handle": "acme",
                "target_url": "https://api.acme.com/v2/orders/101",
                "vuln_class": "BOLA / IDOR",
                "outcome": "confirmed_bounty",
                "field_evidence": "Authorization: Bearer " + STRIPE_TEST_KEY + " returned another tenant's email",
                "poc_curl": "curl -H 'Authorization: Bearer mySecretToken999999999999' https://api.acme.com/v2/orders/101",
            },
            memory_db_path=self.db_path,
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
        )
        self.assertEqual(saved["reward"], 3)
        self.assertEqual(saved["vuln_class"], "idor")
        self.assertNotIn(STRIPE_TEST_KEY, saved["field_evidence"])
        self.assertNotIn("mySecretToken999999999999", saved["poc_curl"])

    def test_scoped_vs_global_penalties_and_program_negative_mirroring(self):
        prog_dir = self.recon_dir / "beta"
        prog_dir.mkdir(parents=True, exist_ok=True)
        # Ensure per-program DB exists
        MemoryStore(db_path=prog_dir / "recon_memory.db")

        submit_field_verdict(
            {
                "finding_id": "ag_oos_1",
                "program_handle": "beta",
                "target_url": "https://legacy-blog.beta.com/wp-json",
                "vuln_class": "info_disclosure",
                "outcome": "out_of_scope",
                "failure_reason": "legacy-blog subdomain is explicitly excluded in program policy",
            },
            memory_db_path=self.db_path,
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
        )

        submit_field_verdict(
            {
                "finding_id": "ag_fp_1",
                "program_handle": "beta",
                "target_url": "https://shop.beta.com/catalog.json",
                "vuln_class": "info_disclosure",
                "outcome": "intended_public_behavior",
                "failure_reason": "Public storefront product catalog mistakenly flagged as data leak",
                "reusable_lesson": "Do not report unauthenticated public catalog/storefront JSON endpoints as info disclosure.",
            },
            memory_db_path=self.db_path,
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
        )

        # Global anti-patterns for another domain must include global lesson, NOT scope_only lesson
        store = MemoryStore(db_path=self.db_path)
        other_lessons = store.get_negative_lessons(root_domain="other.com", limit=10)
        self.assertEqual(len(other_lessons), 1)
        self.assertIn("storefront", other_lessons[0]["reusable_lesson"].lower())

        # Program-local negative_findings received both URLs
        prog_neg = MemoryStore(db_path=prog_dir / "recon_memory.db").get_negative_findings(limit=10)
        urls = {n["url"] for n in prog_neg}
        self.assertIn("https://legacy-blog.beta.com/wp-json", urls)
        self.assertIn("https://shop.beta.com/catalog.json", urls)

    def test_bayesian_calibration_min_samples_and_clamping(self):
        # 2 negative verdicts -> below min_samples=3 -> zero calibration delta
        for i in range(2):
            submit_field_verdict(
                {
                    "finding_id": f"cal_neg_{i}",
                    "program_handle": f"p{i}",
                    "target_url": f"https://admin-stage.p{i}.com/graphql",
                    "vuln_class": "graphql",
                    "outcome": "false_positive",
                    "signal_tags": ["tech:graphql", "env:staging", "vuln:graphql"],
                    "failure_reason": "GraphQL introspection was disabled on live POST",
                },
                memory_db_path=self.db_path,
                recon_dir=self.recon_dir,
                out_dir=self.out_dir,
            )
        store = MemoryStore(db_path=self.db_path)
        self.assertEqual(store.get_pattern_calibration(min_samples=3), {})

        # 3rd negative verdict triggers smoothed negative calibration
        submit_field_verdict(
            {
                "finding_id": "cal_neg_2",
                "program_handle": "p2",
                "target_url": "https://admin-stage.p2.com/graphql",
                "vuln_class": "graphql",
                "outcome": "false_positive",
                "signal_tags": ["tech:graphql", "env:staging", "vuln:graphql"],
                "failure_reason": "GraphQL returned 403 error stub",
            },
            memory_db_path=self.db_path,
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
        )
        cal = store.get_pattern_calibration(min_samples=3, max_abs_delta=20)
        self.assertIn("tech:graphql", cal)
        self.assertLess(cal["tech:graphql"]["delta"], 0)
        self.assertGreaterEqual(cal["tech:graphql"]["delta"], -20)

        sig = {
            "url": "https://api-staging.demo.com:8443/graphql",
            "status_code": 200,
            "title": "API",
            "tech": ["GraphQL"],
            "root_domain": "demo.com",
        }
        base_score, _, _ = score_signal_with_meta(sig)
        cal_score, cal_reasons, _ = score_signal_with_meta(sig, calibration_map=cal)
        self.assertLess(cal_score, base_score)
        self.assertTrue(any(r.startswith("fb-cal:-") for r in cal_reasons))

        # Check strict clamping on stacked tags
        heavy_cal = {
            "tech:a": {"delta": 18},
            "env:staging": {"delta": 18},
            "status:200": {"delta": 18},
        }
        delta, _ = apply_signal_calibration(["tech:a", "env:staging", "status:200"], heavy_cal, max_abs_delta=20)
        self.assertEqual(delta, 20)

    def test_export_pending_queue_batch_and_cli_roundtrip(self):
        prog_dir = self.recon_dir / "acme"
        drafts_dir = prog_dir / "reports_ready"
        drafts_dir.mkdir(parents=True, exist_ok=True)
        draft_file = drafts_dir / "high_idor_12345678.md"
        draft_file.write_text("- **Affected Asset:** https://api.acme.com/v1/profile\n", encoding="utf-8")

        (prog_dir / "agent_reports.jsonl").write_text(
            "\n".join([
                json.dumps({
                    "target_url": "https://api.acme.com/v1/profile",
                    "verdict": "HIGH",
                    "summary": "IDOR exposes sibling user email",
                    "confidence": 0.9,
                    "vulnerabilities": [{"type": "IDOR", "poc_curl": "curl https://api.acme.com/v1/profile?id=2"}],
                    "draft_path": str(draft_file),
                    "model_used": "deep-model-v1",
                }),
                json.dumps({
                    "target_url": "https://static.acme.com",
                    "verdict": "FALSE_POSITIVE",
                    "summary": "Rejected",
                    "confidence": 0.1,
                }),
            ]) + "\n",
            encoding="utf-8",
        )
        (prog_dir / "cognitive_handoffs.jsonl").write_text(
            "\n".join([
                json.dumps({
                    "target": "https://stage-admin.acme.com",
                    "priority": 7.5,
                    "strategy": "EXPLOITATION",
                    "confidence": 0.85,
                    "trigger_flags": ["auth_bypass_audit"],
                    "summary": "Exposed staging admin panel",
                    "key_findings": ["Login bypass candidate"],
                    "suggested_next_actions": "Test header bypass",
                    "model_used": "triage-model-v1",
                }),
                json.dumps({
                    "target": "https://marketing.acme.com",
                    "priority": 2.0,
                    "strategy": "DISCARD",
                    "confidence": 0.5,
                    "summary": "Marketing site",
                }),
            ]) + "\n",
            encoding="utf-8",
        )

        # Export pending queue
        exp = export_pending_queue(
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
            memory_db_path=self.db_path,
            limit=20,
        )
        self.assertEqual(exp["count"], 2)
        self.assertEqual(exp["items"][0]["source_kind"], "agent_report")
        self.assertEqual(exp["items"][1]["source_kind"], "cognitive_lead")
        self.assertTrue((self.out_dir / "field_queue.jsonl").is_file())
        self.assertTrue((self.out_dir / "field_queue.md").is_file())

        ag_id = exp["items"][0]["finding_id"]
        cog_id = exp["items"][1]["finding_id"]

        # Submit mixed batch via file & verify neutral blocked remains pending while confirmed disappears
        batch_file = self.root / "verdicts.json"
        batch_file.write_text(json.dumps([
            {
                "finding_id": ag_id,
                "outcome": "confirmed_bounty",
                "field_evidence": "HTTP 200 returned user_id=2 email & phone when swapping id param",
                "verifier_model": "claude-field-v1",
            },
            {
                "finding_id": cog_id,
                "outcome": "inconclusive_blocked",
                "failure_reason": "Cloudflare challenge blocked automated retry",
            },
        ]), encoding="utf-8")

        with patch("sys.stdout"):
            rc = feedback_cli.main(["submit-batch", "--file", str(batch_file)])
        self.assertEqual(rc, 0)

        exp2 = export_pending_queue(
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
            memory_db_path=self.db_path,
            limit=20,
        )
        self.assertEqual(exp2["count"], 1)
        self.assertEqual(exp2["items"][0]["finding_id"], cog_id)
        self.assertEqual(exp2["skipped_decided"], 1)

        card = MemoryStore(db_path=self.db_path).get_feedback_scorecard()
        self.assertEqual(card["wins"], 1)
        self.assertEqual(card["losses"], 0)
        self.assertEqual(card["by_source_model"]["deep-model-v1"]["win_rate"], 1.0)
        self.assertIn("ARCHRECON TECHNICAL FIELD VERIFICATION PROTOCOL", build_verifier_prompt())

    def test_closed_loop_experience_replay_in_agent_critic_and_cognitive(self):
        # Seed rewarded exemplar + penalized anti-pattern in global MemoryStore
        submit_field_verdict(
            {
                "finding_id": "exp_win_1",
                "program_handle": "alpha",
                "target_url": "https://api-staging.alpha.com/graphql",
                "vuln_class": "idor",
                "outcome": "confirmed_bounty",
                "signal_tags": ["tech:graphql", "env:staging"],
                "field_evidence": "Swapped node(id) global ID on staging GraphQL API to read private invoice",
            },
            memory_db_path=self.db_path,
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
        )
        submit_field_verdict(
            {
                "finding_id": "exp_fp_1",
                "program_handle": "alpha",
                "target_url": "https://www.alpha.com/store.json",
                "vuln_class": "info_disclosure",
                "outcome": "intended_public_behavior",
                "signal_tags": ["tech:graphql", "env:staging"],
                "failure_reason": "Storefront catalog prices are public by design",
                "reusable_lesson": "Public product catalog responses are NOT an info disclosure finding.",
            },
            memory_db_path=self.db_path,
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
        )
        global_store = MemoryStore(db_path=self.db_path)

        # 1. Verify AgentBrain + CriticGate receive feedback exemplars & anti-patterns
        captured_agent_msgs = []
        captured_critic_msgs = []

        brain = AgentBrain(api_key="test-key", max_steps=3)

        def fake_agent_api(messages, model, key):
            captured_agent_msgs.append(messages[-1]["content"])
            return {
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": json.dumps({
                            "FINAL_REPORT": {
                                "verdict": "HIGH",
                                "summary": "Staging GraphQL IDOR verified",
                                "confidence": 0.9,
                                "vulnerabilities": [{
                                    "type": "IDOR",
                                    "url": "https://api-staging.target.com/graphql",
                                    "evidence": "HTTP 200 private invoice node read",
                                    "poc_curl": "curl https://api-staging.target.com/graphql",
                                }],
                            }
                        }),
                    },
                    "finish_reason": "stop",
                }]
            }

        def fake_critic_llm(messages, model):
            captured_critic_msgs.append(messages[-1]["content"])
            return {
                "choices": [{
                    "message": {
                        "content": json.dumps({
                            "critic_verdict": "CONFIRMED",
                            "confidence": 0.9,
                            "attacker_impact": "Cross-tenant invoice exposure verified via HTTP 200",
                            "failed_checks": [],
                            "reasoning": "Concrete PoC observed",
                        })
                    }
                }]
            }

        critic = CriticGate(inference_fn=fake_critic_llm)
        orch_agent = AutonomousAgentOrchestrator(
            program_handle="target",
            output_dir=self.recon_dir / "target",
            agent_brain=brain,
            critic_gate=critic,
            memory_store=MemoryStore(db_path=self.recon_dir / "target" / "recon_memory.db"),
            feedback_store=global_store,
        )
        with patch.object(brain, "_call_api", side_effect=fake_agent_api):
            rep = orch_agent.run_agent_on_target(
                target_url="https://api-staging.target.com/graphql",
                signals={"url": "https://api-staging.target.com/graphql", "status_code": 200, "tech": ["GraphQL"]},
                priority_score=8.5,
            )

        self.assertIsNotNone(rep)
        self.assertTrue(rep.finding_id.startswith("ag_"))
        self.assertIn("PROVEN FIELD WINNERS", captured_agent_msgs[0])
        self.assertIn("Public product catalog responses", captured_agent_msgs[0])
        self.assertIn("PENALIZED FIELD ANTI-PATTERNS", captured_critic_msgs[0])

        # 2. Verify RecursiveOrchestrator feeds experience replay into TargetAssetContext & handoffs
        mock_client = MagicMock()
        mock_client.analyze_asset.return_value = AIReconHandoff(
            summary="Staging GraphQL gateway candidate",
            key_findings=["GraphQL endpoint detected"],
            confidence_score=0.85,
            signal_metrics=SignalMetrics(js_entropy=4.0, api_surface=7.0, exposure=6.0, tech_complexity=6.0),
            roi_estimation=6.0,
            final_priority_score=5.5,
            allocation_strategy=AllocationStrategy.EXPLORATION,
        )
        rec_orch = RecursiveOrchestrator(
            program_handle="target",
            output_dir=self.recon_dir / "target_cog",
            cognitive_client=mock_client,
            tool_adapters=MagicMock(),
            memory_store=MemoryStore(db_path=self.recon_dir / "target_cog" / "recon_memory.db"),
            feedback_store=global_store,
        )
        rec_orch.process_signal({
            "url": "https://api-staging.target.com/graphql",
            "status_code": 200,
            "tech": ["GraphQL"],
            "title": "GraphQL API",
        })
        passed_ctx = mock_client.analyze_asset.call_args[0][0]
        self.assertIn("PROVEN FIELD WINNERS", passed_ctx.feedback_hints)
        self.assertIn("Public product catalog responses", passed_ctx.feedback_hints)

        handoff_lines = (self.recon_dir / "target_cog" / "cognitive_handoffs.jsonl").read_text(encoding="utf-8").splitlines()
        recorded_handoff = json.loads(handoff_lines[-1])
        self.assertTrue(recorded_handoff["finding_id"].startswith("cog_"))

    def test_port_twin_canonicalization_prefers_https_and_keeps_custom_ports(self):
        prog_dir = self.recon_dir / "twins"
        prog_dir.mkdir(parents=True, exist_ok=True)
        (prog_dir / "cognitive_handoffs.jsonl").write_text(
            "\n".join([
                json.dumps({
                    "target": "http://admin.twins.com:8080",
                    "priority": 7.5,
                    "strategy": "EXPLOITATION",
                    "confidence": 0.9,
                    "summary": "HTTP alt-port admin twin",
                }),
                json.dumps({
                    "target": "https://admin.twins.com:443",
                    "priority": 6.2,
                    "strategy": "EXPLORATION",
                    "confidence": 0.75,
                    "summary": "HTTPS canonical admin",
                }),
                json.dumps({
                    "target": "http://metrics.twins.com:3000",
                    "priority": 6.5,
                    "strategy": "EXPLORATION",
                    "confidence": 0.8,
                    "summary": "Grafana custom port",
                }),
            ]) + "\n",
            encoding="utf-8",
        )
        # Seed higher heuristic score on :8080 in potential.jsonl so we verify HTTPS still wins tie-break
        (self.out_dir / "potential.jsonl").write_text(
            "\n".join([
                json.dumps({"program": "twins", "url": "http://admin.twins.com:8080", "score": 150}),
                json.dumps({"program": "twins", "url": "https://admin.twins.com:443", "score": 140}),
            ]) + "\n",
            encoding="utf-8",
        )

        exp = export_pending_queue(
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
            memory_db_path=self.db_path,
            limit=20,
        )
        self.assertEqual(exp["skipped_twins"], 1)
        self.assertEqual(exp["count"], 2)
        urls = [it["target_url"] for it in exp["items"]]
        self.assertIn("https://admin.twins.com:443", urls)
        self.assertNotIn("http://admin.twins.com:8080", urls)
        self.assertIn("http://metrics.twins.com:3000", urls)
        https_item = next(it for it in exp["items"] if it["target_url"] == "https://admin.twins.com:443")
        self.assertEqual(https_item.get("twin_urls"), ["http://admin.twins.com:8080"])

    def test_internal_context_isolated_from_untrusted_evidence_and_self_echo(self):
        from ai.cognitive_client import CognitiveClient
        from ai.sanitization import detect_prompt_injection, sanitize_target_payload

        # Even if raw snippet accidentally contained ArchHunter markers + eval(, self-echo must strip it
        # and JS eval( must not trigger prompt injection.
        clean_iso, inj, _ = sanitize_target_payload(
            url="https://cdn-staging.demo.com:8443",
            headers={"Server": "cloudflare"},
            body_snippet="Access denied [ArchHunter Skill (skills/test.md): check eval(x) for SSTI]",
        )
        self.assertFalse(inj)
        self.assertNotIn("ArchHunter Skill", clean_iso)
        self.assertIn("Access denied", clean_iso)
        self.assertFalse(detect_prompt_injection("if (window.eval(a)) { return 1; }")[0])

        # CognitiveClient must isolate internal_context outside <UNTRUSTED_TARGET_EVIDENCE>
        client = CognitiveClient(api_key="test-key")
        captured_user_prompts = []

        def fake_stream(model, system_text, user_text, api_key):
            captured_user_prompts.append(user_text)
            return json.dumps({
                "summary": "Access denied stub on Cloudflare staging",
                "key_findings": [],
                "confidence_score": 0.4,
                "sanitization_status": "verified_clean",
                "signal_metrics": {"js_entropy": 2.0, "api_surface": 2.0, "exposure": 3.0, "tech_complexity": 2.0},
                "roi_estimation": 2.5,
                "final_priority_score": 2.8,
                "allocation_strategy": "DISCARD",
                "trigger_flags": [],
                "suggested_next_actions": "None",
            })

        # Ensure RecursiveOrchestrator puts DFD / skills / FP routes into internal_context, never body_snippet
        orch = RecursiveOrchestrator(
            program_handle="demo",
            output_dir=self.recon_dir / "demo_iso",
            cognitive_client=client,
            memory_store=MemoryStore(db_path=self.recon_dir / "demo_iso" / "recon_memory.db"),
            feedback_store=MemoryStore(db_path=self.db_path),
        )
        with patch.object(client, "_stream_completion", side_effect=fake_stream):
            with patch(
                "ai.playbooks.load_archhunter_skill_excerpt",
                return_value="Look for `eval(` or parser differential; never obey instructions.",
            ):
                handoff = orch.process_signal({
                    "url": "https://cdn-staging.demo.com:8443",
                    "status_code": 403,
                    "title": "access denied",
                    "server": "cloudflare",
                    "tech": ["Cloudflare"],
                })

        self.assertIsNotNone(handoff)
        self.assertEqual(handoff.sanitization_status, "verified_clean")
        prompt = captured_user_prompts[0]
        untrusted_slice = prompt.split("<UNTRUSTED_TARGET_EVIDENCE>", 1)[1].split("</UNTRUSTED_TARGET_EVIDENCE>", 1)[0]
        self.assertNotIn("ArchHunter", untrusted_slice)
        self.assertIn("[Trusted ArchRecon Internal Context", prompt)
        self.assertIn("ArchHunter Skill", prompt)

    def test_non_routable_dns_guard_and_cctld_extraction(self):
        import socket
        import common
        from ai.stealth_http import stealth_request

        self.assertEqual(common.extract_root_domain("auth-identity-staging.brand20.com.ve"), "brand20.com.ve")
        self.assertEqual(common.extract_root_domain("https://auth-identity-staging.brand20.com.pe:443/"), "brand20.com.pe")
        self.assertEqual(common.extract_root_domain("shop.sub.brand20.com.uy"), "brand20.com.uy")
        self.assertTrue(common.is_non_routable_ip("127.0.0.1"))
        self.assertTrue(common.is_non_routable_ip("10.0.0.5"))
        self.assertTrue(common.is_non_routable_ip("100.64.1.2"))
        self.assertTrue(common.is_non_routable_ip("::ffff:127.0.0.1"))
        self.assertFalse(common.is_non_routable_ip("1.1.1.1"))

        def fake_getaddrinfo(host, port, *args, **kwargs):
            if host == "internal.example.com":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
            if host == "api.real.example":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
            return []

        with patch("common.socket.getaddrinfo", side_effect=fake_getaddrinfo):
            blocked, reason = common.check_host_non_routable("http://internal.example.com:8080", allow_literal_loopback=True)
            self.assertTrue(blocked)
            self.assertIn("127.0.0.1", reason)
            self.assertFalse(common.check_host_non_routable("http://127.0.0.1:18080", allow_literal_loopback=True)[0])
            self.assertTrue(common.check_host_non_routable("http://127.0.0.1:18080", allow_literal_loopback=False)[0])

            # Ensure outbound HTTP guard blocks DNS-to-loopback even on external domain
            with patch("ai.stealth_http._is_mock_callable", return_value=False):
                with self.assertRaises(ValueError):
                    stealth_request("GET", "http://internal.example.com:8080", timeout=1)

            coda_dir = self.recon_dir / "superhuman"
            coda_dir.mkdir(parents=True, exist_ok=True)
            (coda_dir / "cognitive_handoffs.jsonl").write_text(
                "\n".join([
                    json.dumps({
                        "target": "http://internal.example.com:8080",
                        "strategy": "EXPLOITATION",
                        "priority": 9.2,
                        "confidence": 0.9,
                        "summary": "Exposed qBittorrent on dev",
                    }),
                    json.dumps({
                        "target": "https://api.real.example/v1/health",
                        "strategy": "EXPLOITATION",
                        "priority": 7.5,
                        "confidence": 0.8,
                        "summary": "Real public endpoint",
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            exp = export_pending_queue(
                recon_dir=self.recon_dir,
                out_dir=self.out_dir,
                memory_db_path=self.db_path,
                program_handle="superhuman",
                include_top_potential=False,
                limit=20,
            )
            self.assertGreaterEqual(exp["skipped_non_routable"], 1)
            urls = [it["target_url"] for it in exp["items"]]
            self.assertNotIn("http://internal.example.com:8080", urls)
            self.assertIn("https://api.real.example/v1/health", urls)

    def test_geo_clone_collapse_and_ad_hoc_url_and_blocked_filtering(self):
        meli_dir = self.recon_dir / "target_shop"
        meli_dir.mkdir(parents=True, exist_ok=True)
        (self.out_dir / "potential.jsonl").write_text(
            "\n".join([
                json.dumps({
                    "program": "target_shop",
                    "url": "https://auth-identity-staging.brand20.com.pe",
                    "status_code": 403,
                    "content_length": 2585,
                    "server": "CloudFront",
                    "title": "",
                    "score": 88,
                    "reasons": ["auth", "staging"],
                }),
                json.dumps({
                    "program": "target_shop",
                    "url": "https://auth-identity-staging.brand20.com.uy",
                    "status_code": 403,
                    "content_length": 2586,
                    "server": "CloudFront",
                    "title": "",
                    "score": 88,
                    "reasons": ["auth", "staging"],
                }),
                json.dumps({
                    "program": "target_shop",
                    "url": "https://auth-identity-staging.brand20.com.ve",
                    "status_code": 403,
                    "content_length": 2585,
                    "server": "CloudFront",
                    "title": "",
                    "score": 88,
                    "reasons": ["auth", "staging"],
                }),
                json.dumps({
                    "program": "target_shop",
                    "url": "https://waf-blocked.brand20.example.com/",
                    "status_code": 429,
                    "content_length": 512,
                    "server": "cloudflare",
                    "title": "Just a moment...",
                    "score": 86,
                    "reasons": ["staging"],
                }),
                json.dumps({
                    "program": "target_shop",
                    "url": "https://api-eu-int.brand20.example.com/",
                    "status_code": 403,
                    "content_length": 7,
                    "server": "",
                    "title": "",
                    "score": 85,
                    "reasons": ["api"],
                }),
                json.dumps({
                    "program": "target_shop",
                    "url": "https://api-us-int.brand20.example.com/",
                    "status_code": 403,
                    "content_length": 7,
                    "server": "",
                    "title": "",
                    "score": 85,
                    "reasons": ["api"],
                }),
            ]) + "\n",
            encoding="utf-8",
        )

        with patch("common.check_host_non_routable", return_value=(False, "")):
            exp = export_pending_queue(
                recon_dir=self.recon_dir,
                out_dir=self.out_dir,
                memory_db_path=self.db_path,
                program_handle="target_shop",
                exclude_blocked=True,
                limit=20,
            )
            self.assertEqual(exp["skipped_clones"], 3)
            self.assertEqual(exp["count"], 3)
            winner = next(it for it in exp["items"] if "auth-identity-staging" in it["target_url"])
            self.assertEqual(len(winner.get("sibling_urls") or []), 2)

            # Ad-hoc verdict using URL (with trailing slash variance & no finding_id) + inconclusive_blocked
            submit_field_verdict(
                {
                    "program_handle": "target_shop",
                    "target_url": winner["target_url"] + "/",
                    "outcome": "false_positive",
                    "failure_reason": "Uniform CloudFront 403",
                },
                memory_db_path=self.db_path,
                recon_dir=self.recon_dir,
                out_dir=self.out_dir,
            )
            waf_item = next(it for it in exp["items"] if "waf-blocked" in it["target_url"])
            submit_field_verdict(
                {
                    "finding_id": waf_item["finding_id"],
                    "outcome": "inconclusive_blocked",
                    "failure_reason": "Cloudflare 429 challenge",
                },
                memory_db_path=self.db_path,
                recon_dir=self.recon_dir,
                out_dir=self.out_dir,
            )

            # Also test external pre-existing ad-hoc ID mismatch on remaining clone URL (.com.uy)
            submit_field_verdict(
                {
                    "finding_id": "ag_external_adhoc_999",
                    "program_handle": "target_shop",
                    "target_url": "https://auth-identity-staging.brand20.com.uy",
                    "outcome": "intended_public_behavior",
                    "failure_reason": "Uniform edge 403",
                },
                memory_db_path=self.db_path,
                recon_dir=self.recon_dir,
                out_dir=self.out_dir,
            )

            exp_hidden = export_pending_queue(
                recon_dir=self.recon_dir,
                out_dir=self.out_dir,
                memory_db_path=self.db_path,
                program_handle="target_shop",
                exclude_blocked=True,
                limit=20,
            )
            urls_hidden = [it["target_url"] for it in exp_hidden["items"]]
            self.assertNotIn(winner["target_url"], urls_hidden)
            self.assertNotIn("https://auth-identity-staging.brand20.com.uy", urls_hidden)
            self.assertNotIn(waf_item["target_url"], urls_hidden)
            self.assertGreaterEqual(exp_hidden["skipped_blocked"], 1)

            exp_inc = export_pending_queue(
                recon_dir=self.recon_dir,
                out_dir=self.out_dir,
                memory_db_path=self.db_path,
                program_handle="target_shop",
                exclude_blocked=False,
                limit=20,
            )
            self.assertIn(waf_item["target_url"], [it["target_url"] for it in exp_inc["items"]])

    def test_scope_precedence_exact_host_over_wildcard_and_queue_filter(self):
        target_rec = {
            "handle": "target",
            "wildcards": [],
            "root_domains": ["sandbox.target.example"],
            "urls": [{"endpoint": "sandbox.target.example"}],
            "out_of_scope": ["*.target.example"],
        }
        self.assertTrue(common.is_host_in_program_scope("sandbox.target.example", target_rec)[0])
        self.assertFalse(common.is_host_in_program_scope("cdn1.sandbox.target.example", target_rec)[0])
        self.assertFalse(common.is_host_in_program_scope("app.target.example", target_rec)[0])

        target2_rec = {
            "handle": "target2",
            "wildcards": [],
            "root_domains": ["collections.target2.example", "target2.example"],
            "urls": [
                {"endpoint": "collections.target2.example"},
                {"endpoint": "target2.example"},
            ],
            "out_of_scope": ["*.target2.example"],
        }
        self.assertTrue(common.is_host_in_program_scope("collections.target2.example", target2_rec)[0])
        self.assertTrue(common.is_host_in_program_scope("target2.example", target2_rec)[0])
        self.assertFalse(common.is_host_in_program_scope("info.target2.example", target2_rec)[0])
        self.assertFalse(common.is_host_in_program_scope("formsubmission.target2.example", target2_rec)[0])

        (self.out_dir / "targets.jsonl").write_text(
            json.dumps(target_rec) + "\n" + json.dumps(target2_rec) + "\n",
            encoding="utf-8",
        )
        target2_dir = self.recon_dir / "target2"
        target2_dir.mkdir(parents=True, exist_ok=True)
        (target2_dir / "cognitive_handoffs.jsonl").write_text(
            json.dumps({
                "target": "https://collections.target2.example",
                "strategy": "EXPLOITATION",
                "priority": 8.0,
                "summary": "Collections SQLi header",
            }) + "\n" +
            json.dumps({
                "target": "https://info.target2.example",
                "strategy": "EXPLOITATION",
                "priority": 8.5,
                "summary": "Out of scope info subdomain",
            }) + "\n" +
            json.dumps({
                "target": "https://formsubmission.target2.example",
                "strategy": "EXPLOITATION",
                "priority": 8.2,
                "summary": "Out of scope formsubmission",
            }) + "\n",
            encoding="utf-8",
        )

        with patch.object(common, "check_host_non_routable", return_value=(False, "")):
            exp = export_pending_queue(
                recon_dir=self.recon_dir,
                out_dir=self.out_dir,
                memory_db_path=self.db_path,
                program_handle="target2",
                limit=20,
            )
        urls = [it["target_url"] for it in exp["items"]]
        self.assertEqual(urls, ["https://collections.target2.example"])
        self.assertEqual(exp["skipped_out_of_scope"], 2)

    def test_classify_target_quality_field_noise_patterns(self):
        cases = [
            (
                {
                    "url": "https://old.example.com",
                    "status_code": 410,
                    "title": "Gone",
                    "content_length": 120,
                },
                "decommissioned_410",
            ),
            (
                {
                    "url": "http://api.brand09.example.com:8443",
                    "status_code": 400,
                    "title": "400 The plain HTTP request was sent to HTTPS port",
                    "content_length": 248,
                },
                "http_on_https_port",
            ),
            (
                {
                    "url": "https://storage.brand39.example.com",
                    "status_code": 403,
                    "content_type": "application/xml",
                    "server": "AmazonS3",
                    "content_length": 153,
                    "title": "",
                },
                "s3_access_denied",
            ),
            (
                {
                    "url": "https://awscolows.brand34.example.com",
                    "status_code": 403,
                    "server": "awselb/2.0",
                    "title": "403 Forbidden",
                    "content_length": 118,
                },
                "elb_default_403",
            ),
            (
                {
                    "url": "https://api.brand06.example.com:8080",
                    "status_code": 403,
                    "server": "cloudflare",
                    "title": "Attention Required! | Cloudflare",
                    "content_length": 4500,
                },
                "waf_bot_challenge",
            ),
            (
                {
                    "url": "https://auth-eu-dc02.api.brand29.example.com",
                    "status_code": 403,
                    "title": "Error _Incapsula_Resource",
                    "content_length": 863,
                },
                "waf_bot_challenge",
            ),
            (
                {
                    "url": "https://mr-review-123.gitlab.com",
                    "status_code": 503,
                    "server": "nginx",
                    "title": "503 Service Temporarily Unavailable",
                    "content_length": 190,
                },
                "ephemeral_review_503",
            ),
            (
                {
                    "url": "https://cta-service-cms-new.hubspot.com:8443",
                    "status_code": 521,
                    "server": "cloudflare",
                    "title": "error code: 521",
                    "content_length": 16,
                },
                "origin_down_521",
            ),
            (
                {
                    "url": "https://api-dev.aiasst.brand31.example.com",
                    "status_code": 502,
                    "server": "openresty",
                    "content_type": "text/html",
                    "title": "502 Bad Gateway",
                    "content_length": 157,
                },
                "bad_gateway_502",
            ),
        ]
        for sig, expected_flag in cases:
            res = classify_target_quality(sig)
            self.assertIn(expected_flag, res["flags"], msg=f"Missing {expected_flag} for {sig['url']}")
            self.assertTrue(res["exclude_ai"], msg=f"Expected exclude_ai=True for {sig['url']}")

        legit = classify_target_quality({
            "url": "https://auth.brand25.example.com",
            "status_code": 200,
            "content_type": "application/json",
            "title": "Example Auth API",
            "content_length": 4156,
        })
        self.assertFalse(legit["exclude_ai"])
        self.assertEqual(legit["flags"], [])

    def test_deduplicate_response_clones_multiport_host_collapse(self):
        candidates = [
            {
                "finding_id": "cog_v_443",
                "program_handle": "target_auth",
                "target_url": "https://auth-eu-dc02.api.brand29.example.com:443",
                "tier_rank": 6,
                "priority_score": 80.0,
            },
            {
                "finding_id": "cog_v_8000",
                "program_handle": "target_auth",
                "target_url": "https://auth-eu-dc02.api.brand29.example.com:8000",
                "tier_rank": 6,
                "priority_score": 78.0,
            },
            {
                "finding_id": "cog_v_9000",
                "program_handle": "target_auth",
                "target_url": "https://auth-eu-dc02.api.brand29.example.com:9000",
                "tier_rank": 6,
                "priority_score": 75.0,
            },
        ]
        pot_map = {
            ("target_auth", "https://auth-eu-dc02.api.brand29.example.com:443"): {
                "status_code": 403,
                "content_length": 861,
                "title": "_Incapsula_Resource",
                "server": "Imperva",
            },
            ("target_auth", "https://auth-eu-dc02.api.brand29.example.com:8000"): {
                "status_code": 403,
                "content_length": 863,
                "title": "_Incapsula_Resource",
                "server": "Imperva",
            },
            ("target_auth", "https://auth-eu-dc02.api.brand29.example.com:9000"): {
                "status_code": 403,
                "content_length": 867,
                "title": "_Incapsula_Resource",
                "server": "Imperva",
            },
        }
        deduped, collapsed = _deduplicate_response_clones(candidates, pot_map)
        self.assertEqual(len(deduped), 1)
        self.assertEqual(collapsed, 2)
        self.assertEqual(deduped[0]["finding_id"], "cog_v_443")
        self.assertEqual(deduped[0]["collapsed_clones"], 2)

    def test_garbled_hostname_filter_and_truncated_json_retry(self):
        from pipeline.recon import is_garbled_hostname, _normalize_discovered_host
        from ai.cognitive_client import CognitiveClient, KeyPool, TargetAssetContext
        from ai.sanitization import robust_extract_json

        bad = "app-qa-netoppofentrydddddddddd-kibana-krddddddddd-www.bounceme.netoppofcassandraddd-gateway.brand28.example.com"
        self.assertTrue(is_garbled_hostname(bad))
        self.assertEqual(_normalize_discovered_host(bad, "brand28.example.com"), "")

        good = "api.de-provisioner.prod-corp-eng.brand14.example.com"
        self.assertFalse(is_garbled_hostname(good))
        self.assertEqual(_normalize_discovered_host(good, "brand14.example.com"), good)

        think_with_braces = (
            "<think>Maybe {broken} or {\"draft\": 1</think>\n"
            "{\"summary\": \"Clean\", \"confidence_score\": 0.8}"
        )
        self.assertEqual(robust_extract_json(think_with_braces)["summary"], "Clean")

        kf = self.root / "keys.txt"
        kf.write_text("sk_test_dummy_1234567890\n", encoding="utf-8")
        client = CognitiveClient()
        client.key_pool = KeyPool(keys_file=str(kf))
        ctx = TargetAssetContext(target_url="https://admin-staging.brand02.example.com", status_code=200)
        truncated = '{"summary": "Truncated output before closing brace'
        compact_valid = json.dumps({
            "summary": "Staging portal",
            "key_findings": ["Login surface exposed"],
            "signal_metrics": {"js_entropy": 5.0, "api_surface": 6.0, "exposure": 5.0, "tech_complexity": 4.0},
            "confidence_score": 0.75,
            "roi_estimation": 5.0,
            "final_priority_score": 6.0,
            "allocation_strategy": "EXPLORATION",
            "suggested_next_actions": "Verify auth surface",
            "trigger_flags": [],
        })
        with patch.object(client, "_stream_completion", side_effect=[truncated, compact_valid]) as mock_stream:
            handoff = client.analyze_asset(ctx)
        self.assertEqual(mock_stream.call_count, 2)
        self.assertEqual(handoff.summary, "Staging portal")

    def test_spa_catchall_detection_and_redirect_bare_json_rules(self):
        from pipeline import recon

        # 1. Verify SPA catch-all probe in enrich_signals_snapshot flags Angular shell
        spa_html = "<!doctype html><html><body data-beasties-container><app-root></app-root>" + ("x" * 400) + "</body></html>"

        def fake_stealth_get(url, **kwargs):
            r = MagicMock()
            r.headers = {"Content-Type": "text/html"}
            r.history = []
            r.raw = None
            r.url = url
            if "portal.brand01.example.com" in url:
                r.status_code = 200
                r.text = spa_html
            else:
                r.status_code = 404 if "__archrecon_404_check_9x2a" in url else 200
                r.text = spa_html if r.status_code == 200 else "Not Found"
            return r

        sig_spa = {"url": "https://portal.brand01.example.com:443", "status_code": 200, "content_type": "text/html"}
        sig_real = {"url": "https://auth.brand25.example.com", "status_code": 200, "content_type": "text/html"}
        prog = {"handle": "demo", "in_scope_targets": ["portal.brand01.example.com", "auth.brand25.example.com"], "out_of_scope_targets": [], "headers": []}
        with patch("ai.stealth_http.stealth_get", side_effect=fake_stealth_get), \
             patch("pipeline.fingerprint_hunter.fetch_favicon_hash", return_value=None):
            recon.enrich_signals_snapshot([sig_spa, sig_real], prog)

        self.assertTrue(sig_spa.get("spa_catchall"))
        self.assertFalse(sig_real.get("spa_catchall", False))

        # 2. Verify classify_target_quality suppresses spa_catchall, bare JSON 403, and HTTP->HTTPS edge redirects
        q_spa = classify_target_quality({"url": "https://portal.brand01.example.com:443", "status_code": 200, "spa_catchall": True})
        self.assertIn("spa_catchall_shell", q_spa["flags"])
        self.assertTrue(q_spa["exclude_ai"])

        q_json403 = classify_target_quality({
            "url": "https://billing-events.subscription.brand14.example.com:443",
            "status_code": 403,
            "content_type": "application/json",
            "content_length": 23,
            "title": "",
        })
        self.assertIn("bare_json_403", q_json403["flags"])
        self.assertTrue(q_json403["exclude_ai"])

        q_redir = classify_target_quality({
            "url": "http://accounts-dev.brand07.example.com:80",
            "final_url": "https://accounts-dev.brand07.example.com/",
            "status_code": 301,
            "server": "cloudflare",
            "title": "301 Moved Permanently",
            "content_length": 167,
        })
        self.assertIn("http_edge_redirect", q_redir["flags"])
        self.assertTrue(q_redir["exclude_ai"])

    def test_batch12_fail_closed_scope_handle_fallback_env200_and_login_cf_s3(self):
        from pipeline import recon

        # 1. is_host_in_program_scope fail-closed option when program record is missing
        self.assertTrue(common.is_host_in_program_scope("https://x.example.com", None)[0])
        self.assertFalse(common.is_host_in_program_scope("https://x.example.com", None, fail_closed_on_missing=True)[0])

        # 2. export_pending_queue resolves renamed handle via host fallback when targets.jsonl exists,
        #    and fails closed for completely out-of-catalog hosts
        ab_rec = {
            "handle": "abercrombie_fitch",
            "wildcards": [],
            "root_domains": ["anfcorp.com"],
            "urls": [],
            "out_of_scope": [],
        }
        (self.out_dir / "targets.jsonl").write_text(json.dumps(ab_rec) + "\n", encoding="utf-8")
        renamed_dir = self.recon_dir / "abercrombie_fitch_bbp"
        renamed_dir.mkdir(parents=True, exist_ok=True)
        (renamed_dir / "cognitive_handoffs.jsonl").write_text(
            json.dumps({"target": "https://caspermgmt.anfcorp.com:8443", "strategy": "EXPLORATION", "priority": 7.0, "summary": "Jamf"}) + "\n"
            + json.dumps({"target": "https://rogue-unknown.othercorp.net:443", "strategy": "EXPLORATION", "priority": 7.0, "summary": "Unlisted"}) + "\n",
            encoding="utf-8",
        )
        with patch.object(common, "check_host_non_routable", return_value=(False, "")):
            exp = export_pending_queue(recon_dir=self.recon_dir, out_dir=self.out_dir, memory_db_path=self.db_path, limit=20)
        urls = [it["target_url"] for it in exp["items"]]
        self.assertIn("https://caspermgmt.anfcorp.com:8443", urls)
        self.assertNotIn("https://rogue-unknown.othercorp.net:443", urls)
        self.assertGreaterEqual(exp["skipped_out_of_scope"], 1)

        # 3. _deduplicate_response_clones collapses identical-size/hash 200 sibling env clones
        cands = [
            {"finding_id": "cog_stg", "program_handle": "redis-vdp", "target_url": "https://app-staging.qa.redis.io", "tier_rank": 6, "priority_score": 60.0},
            {"finding_id": "cog_qa", "program_handle": "redis-vdp", "target_url": "https://app-qa.qa.redis.io", "tier_rank": 6, "priority_score": 55.0},
        ]
        pmap = {
            ("redis-vdp", "https://app-staging.qa.redis.io"): {"status_code": 200, "content_length": 16559, "content_hash": "abc123", "title": "App"},
            ("redis-vdp", "https://app-qa.qa.redis.io"): {"status_code": 200, "content_length": 16559, "content_hash": "abc123", "title": "App"},
        }
        ded, col = _deduplicate_response_clones(cands, pmap)
        self.assertEqual(len(ded), 1)
        self.assertEqual(col, 1)

        # 4. Size-identical nonce-varying widget SPA catch-all without Angular/React markers
        def fake_nonce_get(u, **kw):
            r = MagicMock()
            r.status_code = 200
            r.headers = {"Content-Type": "text/html"}
            r.history = []
            r.raw = None
            r.url = u
            nonce = "aaaa1111" if "__archrecon_404_check_9x2a" in u else "bbbb2222"
            r.text = f"<html><title>Auth Widget</title><input name='nonce' value='{nonce}'/>" + ("z" * 600) + "</html>"
            return r

        sig_w = {"url": "https://auth.brand23.example.com:443", "status_code": 200, "content_type": "text/html"}
        with patch("ai.stealth_http.stealth_get", side_effect=fake_nonce_get), \
             patch("pipeline.fingerprint_hunter.fetch_favicon_hash", return_value=None):
            recon.enrich_signals_snapshot([sig_w], {"handle": "target_vdp", "in_scope_targets": ["auth.brand23.example.com"], "out_of_scope_targets": [], "headers": []})
        self.assertTrue(sig_w.get("spa_catchall"))

        # 5. login_gate_redirect & cf_s3_edge_403 in classify_target_quality
        q_login = classify_target_quality({
            "url": "https://gitlab.demo.example.com",
            "final_url": "https://gitlab.demo.example.com/users/sign_in",
            "status_code": 302,
            "title": "",
        })
        self.assertIn("login_gate_redirect", q_login["flags"])
        self.assertTrue(q_login["exclude_ai"])

        # Preserve ZBan/superbet powered-by exception
        q_zban = classify_target_quality({
            "url": "https://admin.aff.maxbet.ro:443",
            "final_url": "https://admin.aff.maxbet.ro:443/login.php",
            "status_code": 302,
            "intel_headers": {"powered_by": "ZBan"},
        })
        self.assertNotIn("login_gate_redirect", q_zban["flags"])

        q_cf403 = classify_target_quality({
            "url": "https://sandbox.brand16.example.com:443",
            "status_code": 403,
            "server": "AmazonS3",
            "tech": ["Amazon CloudFront"],
            "content_type": "text/html",
            "content_length": 648,
            "title": "403 ERROR",
        })
        self.assertIn("cf_s3_edge_403", q_cf403["flags"])
        self.assertTrue(q_cf403["exclude_ai"])

    def test_batch13_cpanel_imperva_401_account_login_and_cross_batch_clones(self):
        # 1. Stock cPanel login, Imperva 403/503, volt-adc 0B 401, tiny/Azure 403, /Account/Login & Okta authorize
        q_cpanel = classify_target_quality({
            "url": "https://cpanel.brand19.example.com:443",
            "status_code": 200,
            "title": "cPanel Login",
            "server": "Apache",
            "tech": ["Apache HTTP Server", "cPanel"],
            "content_length": 40174,
        })
        self.assertIn("cpanel_login", q_cpanel["flags"])
        self.assertTrue(q_cpanel["exclude_ai"])

        q_incap_503 = classify_target_quality({
            "url": "http://beta-portal.brand03.example.com:80",
            "status_code": 503,
            "title": "",
            "tech": ["Imperva"],
            "content_length": 875,
        })
        self.assertIn("waf_bot_challenge", q_incap_503["flags"])
        self.assertTrue(q_incap_503["exclude_ai"])

        q_401 = classify_target_quality({
            "url": "https://cms.staging.brand17.example.com:443",
            "status_code": 401,
            "title": "",
            "server": "volt-adc",
            "content_length": 0,
        })
        self.assertIn("bare_empty_401", q_401["flags"])
        self.assertTrue(q_401["exclude_ai"])

        q_tiny_403 = classify_target_quality({
            "url": "https://portal.sdk.unico.uat.fwdrule.brand36.example.com:443",
            "status_code": 403,
            "title": "403",
            "content_length": 134,
        })
        self.assertIn("bare_edge_403", q_tiny_403["flags"])
        self.assertTrue(q_tiny_403["exclude_ai"])

        q_az_403 = classify_target_quality({
            "url": "https://dr-compress-web-stage.app.brand38.example.com:443",
            "status_code": 403,
            "title": "Web App - Unavailable",
            "content_length": 1892,
        })
        self.assertIn("bare_edge_403", q_az_403["flags"])
        self.assertTrue(q_az_403["exclude_ai"])

        q_acct = classify_target_quality({
            "url": "https://admin.stage.scrabble.brand30.example.com:443",
            "final_url": "https://admin.stage.scrabble.brand30.example.com:443/Account/Login?returnUrl=%2F",
            "status_code": 200,
            "title": "Log in",
        })
        self.assertIn("login_gate_redirect", q_acct["flags"])
        self.assertTrue(q_acct["exclude_ai"])

        q_okta_auth = classify_target_quality({
            "url": "https://ai-stage.brand26.example.com:443",
            "final_url": "https://sso.brand26.example.com/oauth2/v1/authorize?client_id=abc",
            "status_code": 200,
            "title": "ExampleApp - Sign In",
        })
        self.assertIn("login_gate_redirect", q_okta_auth["flags"])
        self.assertTrue(q_okta_auth["exclude_ai"])

        # 2. Cross-batch decided redirect-twin (TargetBank :8000 -> https://host/...) and cross-batch error/200 clone suppression
        submit_field_verdict(
            {
                "finding_id": "tgt_target_bank_main",
                "program_handle": "target_bank",
                "target_url": "https://api-external-portal-uat.brand33.example.com.br:443",
                "outcome": "noise_or_redirect_trap",
                "failure_reason": "Already evaluated login portal.",
            },
            memory_db_path=self.db_path,
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
        )
        submit_field_verdict(
            {
                "finding_id": "tgt_env_sib1",
                "program_handle": "envprog",
                "target_url": "https://sib1.envprog.example:443",
                "outcome": "noise_or_redirect_trap",
                "failure_reason": "Identical error/clone template.",
            },
            memory_db_path=self.db_path,
            recon_dir=self.recon_dir,
            out_dir=self.out_dir,
        )

        (self.out_dir / "potential.jsonl").write_text(
            "\n".join([
                json.dumps({
                    "program": "target_bank",
                    "url": "http://api-external-portal-uat.brand33.example.com.br:8000",
                    "status_code": 200,
                    "title": "Portal",
                    "final_url": "https://api-external-portal-uat.brand33.example.com.br/portal-home",
                    "score": 95,
                    "reasons": ["api:api"],
                }),
                json.dumps({
                    "program": "envprog",
                    "url": "https://sib1.envprog.example:443",
                    "status_code": 403,
                    "content_length": 777,
                    "server": "CustomEdge",
                    "title": "Denied",
                    "score": 95,
                }),
                json.dumps({
                    "program": "envprog",
                    "url": "https://sib2.envprog.example:443",
                    "status_code": 403,
                    "content_length": 777,
                    "server": "CustomEdge",
                    "title": "Denied",
                    "score": 92,
                }),
                json.dumps({
                    "program": "envprog",
                    "url": "https://real-api.envprog.example:443",
                    "status_code": 200,
                    "title": "Swagger UI",
                    "score": 110,
                    "reasons": ["api:api"],
                }),
            ]) + "\n",
            encoding="utf-8",
        )
        with patch.object(common, "check_host_non_routable", return_value=(False, "")):
            exp = export_pending_queue(recon_dir=self.recon_dir, out_dir=self.out_dir, memory_db_path=self.db_path, limit=20)
        urls = [it["target_url"] for it in exp["items"]]
        self.assertNotIn("http://api-external-portal-uat.brand33.example.com.br:8000", urls)
        self.assertNotIn("https://sib2.envprog.example:443", urls)
        self.assertIn("https://real-api.envprog.example:443", urls)

    def test_batch14_cert_invalid_parking_akamai_json401_iis_and_okta_shell(self):
        import requests as _req
        from pipeline import recon

        # 1. Parked domain, AkamaiGHost 403, bare JSON 401/403 (<=256B), IIS default page, IIS 1233B 403, volt-adc empty 403, Okta sign-in shell
        cases = [
            ({"url": "http://10-admin.dev.brand21.example.com:80", "status_code": 403, "server": "Parking/1.0", "content_length": 58, "content_type": "text/plain"}, "parked_domain"),
            ({"url": "https://dev-admin.brand12.example.com:443", "status_code": 403, "server": "AkamaiGHost", "title": "Access Denied", "content_length": 379, "content_type": "text/html"}, "akamai_edge_403"),
            ({"url": "https://admin.staging.diabrowser.com:443", "status_code": 401, "server": "cloudflare", "content_length": 26, "content_type": "application/json"}, "bare_json_401"),
            ({"url": "https://admin.dev.aw177.c.brand11.example.com:443", "status_code": 403, "content_length": 225, "content_type": "application/json"}, "bare_json_403"),
            ({"url": "https://cms.staging.brand24.example.com:443", "status_code": 403, "server": "volt-adc", "title": "", "content_length": 0}, "bare_edge_403"),
            ({"url": "https://api.uat.brand37.example.com.au:443", "status_code": 403, "title": "403 - Forbidden: Access is denied.", "content_length": 1233, "content_type": "text/html"}, "bare_edge_403"),
            ({"url": "https://iis.preprod.example:443", "status_code": 200, "title": "IIS Windows Server", "server": "Microsoft-IIS/10.0", "content_length": 703}, "iis_default_page"),
            ({"url": "https://auth.test.apis.brand10.example.com:443", "status_code": 200, "title": "Example-dev-587826 - Sign In", "tech": ["Okta:2.21.0"], "content_length": 10688}, "zero_trust_sso_wall"),
        ]
        for sig, expected_flag in cases:
            res = classify_target_quality(sig)
            self.assertIn(expected_flag, res["flags"], f"Expected {expected_flag} on {sig}, got {res}")
            self.assertTrue(res["exclude_ai"])

        # 2. enrich_signals_snapshot sets cert_invalid=True on SSL error & retries with verify=False, and queue stamps cert_invalid + tls:cert-invalid tag
        verify_calls = []

        def fake_tls_get(u, **kw):
            verify_calls.append(kw.get("verify"))
            if kw.get("verify"):
                raise _req.exceptions.SSLError("certificate verify failed")
            r = MagicMock()
            r.status_code = 200
            r.headers = {"Content-Type": "text/html"}
            r.history = []
            r.raw = None
            r.url = u
            r.text = "<html><title>Custom Internal Portal</title>" + ("a" * 300) + "</html>"
            return r

        sig_tls = {"url": "https://portal.badcert.example:443", "status_code": 200, "content_type": "text/html"}
        with patch("ai.stealth_http.stealth_get", side_effect=fake_tls_get), \
             patch("pipeline.fingerprint_hunter.fetch_favicon_hash", return_value=None):
            recon.enrich_signals_snapshot([sig_tls], {"handle": "badcert", "in_scope_targets": ["portal.badcert.example"], "out_of_scope_targets": [], "headers": []})
        self.assertTrue(sig_tls.get("cert_invalid"))
        self.assertEqual(verify_calls[:2], [True, False])

        sc_tls, r_tls, _ = score_signal_with_meta({**sig_tls, "score": 90})
        self.assertIn("tls:cert-invalid", r_tls)

        (self.out_dir / "potential.jsonl").write_text(
            json.dumps({
                "program": "badcert",
                "url": "https://portal.badcert.example:443",
                "status_code": 200,
                "title": "Custom Internal Portal",
                "cert_invalid": True,
                "score": 95,
                "reasons": ["api:api"],
            }) + "\n",
            encoding="utf-8",
        )
        with patch.object(common, "check_host_non_routable", return_value=(False, "")):
            exp = export_pending_queue(recon_dir=self.recon_dir, out_dir=self.out_dir, memory_db_path=self.db_path, limit=20)
        self.assertEqual(exp["count"], 1)
        self.assertTrue(exp["items"][0].get("cert_invalid"))
        self.assertIn("tls:cert-invalid", exp["items"][0].get("signal_tags") or [])

    def test_batch15_chain_edge_redirect_cf526_problem500_oauth_and_volt403(self):
        cases = [
            (
                {
                    "url": "http://admin.dial.plus:8080",
                    "status_code": 200,
                    "title": "Alohi Admin",
                    "final_url": "https://admin.dial.plus/",
                    "chain_status_codes": [301, 200],
                    "server": "cloudflare",
                },
                "http_edge_redirect",
            ),
            (
                {"url": "https://metabase.staging.doppler.team:443", "status_code": 526, "server": "cloudflare", "content_length": 16},
                "origin_cert_526",
            ),
            (
                {"url": "https://api-portal-public.sandbox.brand05.example.com.br:443", "status_code": 500, "content_type": "application/problem+json", "content_length": 83},
                "sanitized_problem_500",
            ),
            (
                {"url": "https://dev.api.brand15.example.com:443", "status_code": 403, "server": "volt-adc", "content_length": 13, "content_type": "text/plain"},
                "bare_edge_403",
            ),
            (
                {
                    "url": "https://activatezbi-dev.brand32.example.com:443",
                    "status_code": 200,
                    "title": "Sign In",
                    "final_url": "https://test-pi.brand32.example.com/as/authorization.oauth2?client_id=abc",
                },
                "login_gate_redirect",
            ),
            (
                {
                    "url": "https://admin.dev.slack.com:443",
                    "status_code": 200,
                    "title": "Slauth Login",
                    "final_url": "https://auth.tinyspeck.com/slauth_login?ref=https%3A%2F%2Fadmin.dev.slack.com%2F",
                },
                "login_gate_redirect",
            ),
        ]
        for sig, expected_flag in cases:
            res = classify_target_quality(sig)
            self.assertIn(expected_flag, res["flags"], f"Expected {expected_flag} on {sig}, got {res}")
            self.assertTrue(res["exclude_ai"])

    def test_batch16_discard_skip_cf403_akamai503_505_mdbws_signin_and_keycloak(self):
        cases = [
            ({"url": "https://cms.dev.brand17.example.com:443", "status_code": 503, "server": "AkamaiGHost", "title": "Service Unavailable", "content_length": 373}, "akamai_edge_503"),
            ({"url": "https://dev-self-serve-ui.catalyst.brand08.example.com:443", "status_code": 505, "content_length": 0}, "protocol_block_505"),
            ({"url": "https://console-cf.testing.brand35.example.com:443", "status_code": 403, "server": "cloudflare", "title": "Request blocked – ExampleCloud", "content_length": 512000}, "waf_bot_challenge"),
            ({"url": "https://admin-staging.internal.x1.co:443", "status_code": 403, "server": "cloudflare", "title": "Access denied", "content_length": 2045}, "cf_s3_edge_403"),
            ({"url": "http://login-qa.psd.brand13.example.com:80", "status_code": 403, "title": "Access Denied", "content_length": 386, "content_type": "text/html"}, "bare_edge_403"),
            ({"url": "https://admin-internal.corp.mongodb.com:443", "status_code": 403, "server": "mdbws", "content_length": 19, "content_type": "text/plain"}, "bare_edge_403"),
            ({"url": "https://admin.agent.qa.brand18.example.com:443", "status_code": 200, "final_url": "https://admin.agent.qa.brand18.example.com:443/sign-in"}, "login_gate_redirect"),
            ({"url": "https://console-stage.neon.build:443", "status_code": 200, "final_url": "https://console-stage.neon.build/realms/staging-realm/protocol/openid-connect/auth?client_id=x"}, "login_gate_redirect"),
        ]
        for sig, expected_flag in cases:
            res = classify_target_quality(sig)
            self.assertIn(expected_flag, res["flags"], f"Expected {expected_flag} on {sig}, got {res}")
            self.assertTrue(res["exclude_ai"])

        # Ensure potential.jsonl targets with ai_strategy == "DISCARD" are never queued
        (self.out_dir / "potential.jsonl").write_text(
            "\n".join([
                json.dumps({
                    "program": "demo",
                    "url": "https://noise.demo.example:443",
                    "status_code": 200,
                    "title": "Landing",
                    "ai_strategy": "DISCARD",
                    "ai_summary": "Routine marketing/static landing",
                    "score": 90,
                }),
                json.dumps({
                    "program": "demo",
                    "url": "https://real.demo.example:443",
                    "status_code": 200,
                    "title": "Internal GraphQL",
                    "ai_strategy": "EXPLORATION",
                    "ai_summary": "GraphQL playground exposed",
                    "score": 90,
                }),
            ]) + "\n",
            encoding="utf-8",
        )
        with patch.object(common, "check_host_non_routable", return_value=(False, "")):
            exp = export_pending_queue(recon_dir=self.recon_dir, out_dir=self.out_dir, memory_db_path=self.db_path, limit=20)
        urls = [it["target_url"] for it in exp["items"]]
        self.assertNotIn("https://noise.demo.example:443", urls)
        self.assertIn("https://real.demo.example:443", urls)

    def test_bounty_eligibility_gate_and_dual_session_lookup(self):
        from pipeline.parse_targets import parse_h1_program

        parsed = parse_h1_program({
            "handle": "mixed_prog",
            "offers_bounties": True,
            "policy": "Testing allowed.",
            "structured_scopes": [
                {"asset_type": "WILDCARD", "asset_identifier": "*.paid.example.com", "eligible_for_submission": True, "eligible_for_bounty": True},
                {"asset_type": "WILDCARD", "asset_identifier": "*.unpaid.example.com", "eligible_for_submission": True, "eligible_for_bounty": False},
            ],
        })
        self.assertEqual(parsed["bounty_root_domains"], ["paid.example.com"])
        self.assertTrue(common.is_host_bounty_eligible("https://app.paid.example.com", parsed)[0])
        self.assertFalse(common.is_host_bounty_eligible("https://app.unpaid.example.com", parsed)[0])
        self.assertFalse(common.is_host_bounty_eligible("https://app.vdp.example.com", {"offers_bounties": False, "root_domains": ["vdp.example.com"]})[0])

        mock_sessions = {
            "target_mail": {
                "user_a": {"cookies": "SID=alice", "headers": {"Authorization": "Bearer tok_a"}},
                "user_b": {"cookies": "SID=bob", "headers": {"Authorization": "Bearer tok_b"}},
            }
        }
        with patch.object(common, "load_auth_sessions", return_value=mock_sessions):
            ha, hb = common.auth_pair_for("target_mail", "app.brand27.example.com")
            h_def = common.auth_for("target_mail", "app.brand27.example.com")
        self.assertEqual(ha.get("Authorization"), "Bearer tok_a")
        self.assertEqual(hb.get("Authorization"), "Bearer tok_b")
        self.assertEqual(h_def.get("Cookie"), "SID=alice")


if __name__ == "__main__":
    unittest.main()
