"""
Phase 11 Stage 1 Program & Scope Intelligence Test Suite:
  1. Intigriti & Bugcrowd feed normalization and graceful offline/auth degradation.
  2. Cross-platform scope diffing (H1 x Intigriti x Bugcrowd shadow scope, conflicts, RoE divergence).
  3. 24-48h Scope & Policy Freshness Watcher (baseline suppression, +25/+12 decay boosts, TG alerts).
  4. M&A / Subsidiary Miner strict RoE guardrail (in-wildcard -> recon_input, OOS -> read-only ma_candidates).
  5. Hacktivity disclosed-report summarization -> MemoryStore.program_intel -> Playbooks & CriticGate.
"""

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ai.critic_gate import CriticGate
from ai.memory_store import MemoryStore
from ai.playbooks import build_agent_briefing_sections
from notify.tg import evaluate_alert_gatekeeper
from pipeline.cross_platform_scope import compute_cross_platform_diffs
from pipeline.scope_watcher import compute_policy_sha256, diff_and_update_snapshots
from sources.bugcrowd_feed import normalize_bugcrowd_program
from sources.bugcrowd_feed import sync_programs as sync_bugcrowd
from sources.hacktivity_client import summarize_hacktivity_reports, sync_program_hacktivity
from sources.intigriti_client import normalize_intigriti_program
from sources.intigriti_client import sync_programs as sync_intigriti
from sources.subsidiary_miner import get_cached_in_scope_subsidiaries, mine_program_subsidiaries


class TestPhase11ScopeIntel(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # 1. Intigriti & Bugcrowd Normalizers + Graceful Degradation
    # ------------------------------------------------------------------
    def test_intigriti_and_bugcrowd_normalization_and_auth_skip(self):
        with patch.dict(os.environ, {"INTIGRITI_TOKEN": "", "INTIGRITI_API_KEY": ""}, clear=False), \
             patch("sources.intigriti_client.load_env"):
            skipped = sync_intigriti(force=True, out_path=self.tmp / "ig.json")
            self.assertEqual(skipped, [])

        raw_ig = {
            "id": "prog-1",
            "handle": "acme-bounty",
            "name": "Acme Corp",
            "maxBounty": {"value": 15000, "currency": "USD"},
            "minBounty": {"value": 250, "currency": "USD"},
            "rulesOfEngagement": "Automated scanning is allowed up to 5 requests per second.",
            "domains": [
                {"endpoint": "*.acme.com", "type": {"value": "Wildcard domain"}, "bountyTable": {"value": "Tier 1"}},
                {"endpoint": "shadow.acmelabs.io", "type": {"value": "Url"}, "bountyTable": {"value": "Tier 1"}},
                {"endpoint": "legacy-oos.acme.com", "type": {"value": "Url"}, "bountyTable": {"value": "Out of scope"}},
            ],
        }
        norm_ig = normalize_intigriti_program(raw_ig)
        self.assertEqual(norm_ig["platform"], "intigriti")
        self.assertEqual(norm_ig["automation_policy"], "allowed")
        self.assertEqual(norm_ig["rate_limit_rps"], 5.0)
        self.assertEqual(norm_ig["max_bounty"], 15000)
        self.assertIn("legacy-oos.acme.com", norm_ig["out_of_scope"])
        self.assertIn("acme.com", norm_ig["root_domains"])
        self.assertIn("shadow.acmelabs.io", norm_ig["root_domains"])

        raw_bc = {
            "name": "Acme Corp Public",
            "url": "https://bugcrowd.com/acme-sec",
            "max_payout": 10000,
            "targets": {
                "in_scope": [
                    {"type": "api", "target": "mobile-api.acme.com"},
                    {"type": "website", "target": "portal.acme-subsidiary.net"},
                ],
                "out_of_scope": [{"target": "marketing.acme.com"}],
            },
        }
        norm_bc = normalize_bugcrowd_program(raw_bc)
        self.assertEqual(norm_bc["platform"], "bugcrowd")
        self.assertEqual(norm_bc["handle"], "acme-sec")
        self.assertEqual(norm_bc["max_bounty"], 10000)
        self.assertIn("mobile-api.acme.com", norm_bc["root_domains"])

        mock_resp = MagicMock(status_code=200)
        mock_resp.json.return_value = [raw_bc]
        with patch("sources.bugcrowd_feed.requests.get", return_value=mock_resp), \
             patch("sources.bugcrowd_feed.STAMP", self.tmp / "bc.stamp"):
            res = sync_bugcrowd(force=True, out_path=self.tmp / "bc.json")
            self.assertEqual(len(res), 1)
            self.assertTrue((self.tmp / "bc.json").exists())

    # ------------------------------------------------------------------
    # 2. Cross-Platform Scope Diffing
    # ------------------------------------------------------------------
    def test_cross_platform_shadow_scope_conflicts_and_roe_divergence(self):
        h1_progs = [
            {
                "handle": "acme",
                "name": "Acme Corp",
                "platform": "hackerone",
                "offers_bounties": True,
                "max_bounty": 5000,
                "automation_policy": "forbidden",
                "wildcards": [{"endpoint": "*.acme.com"}],
                "urls": [],
                "out_of_scope": ["qa.acme.com"],
                "root_domains": ["acme.com"],
            }
        ]
        ig_progs = [
            normalize_intigriti_program({
                "id": "1",
                "handle": "acme-bounty",
                "name": "Acme Corp",
                "maxBounty": {"value": 12000},
                "rulesOfEngagement": "Automated scanning is permitted.",
                "domains": [
                    {"endpoint": "*.acme.com", "type": {"value": "Wildcard"}},
                    {"endpoint": "qa.acme.com", "type": {"value": "Url"}},
                    {"endpoint": "forgotten-dev.acmecloud.io", "type": {"value": "Url"}},
                ],
            })
        ]
        bc_progs = [
            normalize_bugcrowd_program({
                "name": "Acme Security",
                "url": "https://bugcrowd.com/acme-vdp",
                "max_payout": 2000,
                "targets": {"in_scope": [{"type": "website", "target": "legacy.acmecdn.net"}]},
            })
        ]

        diffs_file = self.tmp / "cross_platform_diffs.jsonl"
        idx = compute_cross_platform_diffs(h1_progs, ig_progs, bc_progs, diffs_out=diffs_file)

        self.assertIn("acme", idx)
        ann = idx["acme"]
        shadow_assets = {s["asset"] for s in ann["shadow_scope_candidates"]}
        self.assertIn("forgotten-dev.acmecloud.io", shadow_assets)
        self.assertIn("legacy.acmecdn.net", shadow_assets)

        # qa.acme.com is OOS on H1 but in-scope on Intigriti -> flagged as conflict, NOT shadow asset
        self.assertNotIn("qa.acme.com", shadow_assets)
        self.assertEqual(len(ann["scope_conflicts"]), 1)
        self.assertEqual(ann["scope_conflicts"][0]["asset"], "qa.acme.com")

        self.assertTrue(any("hackerone=forbidden vs intigriti=allowed" in r for r in ann["roe_divergence"]))
        self.assertGreater(ann["cross_platform_boost"], 0)
        self.assertTrue(diffs_file.exists())

    # ------------------------------------------------------------------
    # 3. 24-48h Scope & Policy Watcher + Telegram Gatekeeper Whitelist
    # ------------------------------------------------------------------
    def test_scope_watcher_decay_and_alert_gatekeeper(self):
        snap_path = self.tmp / "scope_snapshots.json"
        t0 = datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc)

        base_prog = [{
            "handle": "targetcorp",
            "offers_bounties": True,
            "max_bounty": 3000,
            "automation_policy": "forbidden",
            "recon_mode": "passive",
            "policy_sha256": compute_policy_sha256("No automated scanning."),
            "wildcards": [{"endpoint": "*.targetcorp.com"}],
            "urls": [],
            "mobile": [],
            "priority": 40.0,
        }]

        # Run 1: initial baseline -> zero alerts, zero boost
        events1, alerts1 = diff_and_update_snapshots(
            [dict(base_prog[0])], snapshot_path=snap_path, now_dt=t0, notify=False
        )
        self.assertEqual(events1, [])
        self.assertEqual(alerts1, [])

        # Run 2 (12h later): new acquisition wildcard + policy relaxation
        t1 = t0 + timedelta(hours=12)
        updated_prog = [{
            "handle": "targetcorp",
            "offers_bounties": True,
            "max_bounty": 3000,
            "automation_policy": "allowed",
            "recon_mode": "full",
            "policy_sha256": compute_policy_sha256("Automated scanning is permitted."),
            "wildcards": [{"endpoint": "*.targetcorp.com"}, {"endpoint": "*.newacq.io"}],
            "urls": [],
            "mobile": [],
            "priority": 40.0,
        }]
        events2, alerts2 = diff_and_update_snapshots(
            updated_prog, snapshot_path=snap_path, now_dt=t1, notify=False
        )
        self.assertEqual(len(events2), 1)
        self.assertEqual(updated_prog[0]["scope_watch_boost"], 25.0)
        self.assertEqual(updated_prog[0]["priority"], 65.0)
        self.assertIn("*.newacq.io", updated_prog[0]["fresh_scope_assets"])
        self.assertTrue(any("[NEW SCOPE]" in a for a in alerts2))
        self.assertTrue(any("[POLICY SHIFT]" in a for a in alerts2))

        # Gatekeeper must pass both alert prefixes under critical_only mode
        tg_cfg = {"mode": "critical_only", "allow_progress_updates": True}
        for alert in alerts2:
            allowed, _ = evaluate_alert_gatekeeper(alert, tg_cfg)
            self.assertTrue(allowed, f"TG gatekeeper unexpectedly dropped alert: {alert}")

        # Run 3 (36h after t1 -> decays to +12 boost)
        t2 = t1 + timedelta(hours=30)
        prog_30h = [dict(updated_prog[0], priority=40.0)]
        diff_and_update_snapshots(prog_30h, snapshot_path=snap_path, now_dt=t2, notify=False)
        self.assertEqual(prog_30h[0]["scope_watch_boost"], 12.0)

        # Run 4 (60h after t1 -> expired from 48h boost window)
        t3 = t1 + timedelta(hours=60)
        prog_60h = [dict(updated_prog[0], priority=40.0)]
        diff_and_update_snapshots(prog_60h, snapshot_path=snap_path, now_dt=t3, notify=False)
        self.assertEqual(prog_60h[0]["scope_watch_boost"], 0.0)

    # ------------------------------------------------------------------
    # 4. M&A / Subsidiary Miner RoE Guardrail
    # ------------------------------------------------------------------
    def test_subsidiary_miner_respects_scope_guardrail(self):
        prog = {
            "handle": "acme",
            "name": "Acme Corp",
            "root_domains": ["acme.com"],
            "wildcards": [{"endpoint": "*.acme.com"}],
            "urls": [],
            "out_of_scope": ["legacy.acme.com"],
        }
        cache_path = self.tmp / "subs_cache.json"

        with patch("sources.subsidiary_miner.query_crtsh_org", return_value={"subbrand.acme.com", "legacy.acme.com", "acquired-io.com"}), \
             patch("sources.subsidiary_miner.query_wikidata_subsidiaries", return_value=[{"name": "Acquired Labs", "domain": "acquiredlabs.io", "source": "wikidata"}]), \
             patch("sources.subsidiary_miner.query_sec_edgar", return_value=[]):
            res = mine_program_subsidiaries(prog, force=True, enable_sec=False, cache_path=cache_path)

        # Covered by *.acme.com -> safe for recon_input
        self.assertEqual(res["in_scope_domains"], ["subbrand.acme.com"])
        # Out-of-scope or uncovered acquisitions -> read-only ma_candidates only
        ma_domains = {m["domain"] for m in res["ma_candidates"]}
        self.assertIn("legacy.acme.com", ma_domains)
        self.assertIn("acquired-io.com", ma_domains)
        self.assertIn("acquiredlabs.io", ma_domains)

        # Zero-network cache lookup re-verifies scope identically
        self.assertEqual(get_cached_in_scope_subsidiaries(prog, cache_path=cache_path), ["subbrand.acme.com"])

    # ------------------------------------------------------------------
    # 5. Hacktivity Client + MemoryStore.program_intel + Briefing + CriticGate
    # ------------------------------------------------------------------
    def test_hacktivity_memory_playbook_and_critic_integration(self):
        reports = [
            {
                "title": "IDOR in /api/v1/invoices exposes customer PII",
                "substate": "resolved",
                "weakness": {"name": "Insecure Direct Object Reference (IDOR)"},
                "total_awarded_amount": 2500,
                "url": "https://hackerone.com/reports/1001",
            },
            {
                "title": "OAuth redirect_uri bypass on sso.acme.com /oauth/authorize",
                "substate": "resolved",
                "weakness": {"name": "Open Redirect"},
                "total_awarded_amount": 1500,
                "url": "https://hackerone.com/reports/1002",
            },
            {
                "title": "Missing CSP header informative report",
                "substate": "informative",
                "weakness": {"name": "Configuration"},
                "total_awarded_amount": 0,
                "url": "https://hackerone.com/reports/1003",
            },
        ]
        summary = summarize_hacktivity_reports("acme", reports)
        self.assertEqual(summary["disclosed_count"], 3)
        self.assertEqual(summary["avg_bounty"], 2000.0)
        self.assertTrue(any("/api/v1/invoices" in p or "/oauth/authorize" in p for p in summary["hot_prefixes"]))
        self.assertTrue(any("missing" in r or "informative" in r for r in summary["rejected_patterns"]))

        db_path = self.tmp / "recon_memory.db"
        with patch("sources.hacktivity_client.get_credentials", return_value=("u", "p")), \
             patch("sources.hacktivity_client.fetch_hacktivity_rest", return_value=reports):
            synced = sync_program_hacktivity(
                "acme", force=True, cache_dir=self.tmp / "hack", memory_db_path=db_path
            )

        store = MemoryStore(db_path=db_path)
        stored = store.get_program_intel("acme")
        self.assertIsNotNone(stored)
        self.assertEqual(stored["disclosed_count"], 3)
        self.assertEqual(stored["avg_bounty"], 2000.0)

        briefing = build_agent_briefing_sections(
            "https://sso.acme.com/oauth/authorize",
            signals={"tech": ["OAuth"]},
            program_intel=stored,
        )
        self.assertIn("PROGRAM HACKTIVITY INTEL", briefing)
        self.assertIn("Historically Rewarded Classes", briefing)
        self.assertIn("Triager Rejected", briefing)

        # Verify CriticGate accepts program_intel and injects it into critic LLM prompt cleanly
        captured_prompts = []

        def fake_critic(messages, model):
            captured_prompts.append(messages[-1]["content"])
            return {
                "choices": [{
                    "message": {
                        "content": json.dumps({
                            "critic_verdict": "CONFIRMED",
                            "confidence": 0.92,
                            "failed_checks": [],
                            "attacker_impact": "Reads cross-account invoices via missing ownership check.",
                            "reasoning": "Consistent with program scope and observed HTTP 200 proof.",
                        })
                    }
                }]
            }

        from ai.agent_loop import AgentReport
        report = AgentReport(
            {
                "verdict": "HIGH",
                "summary": "IDOR returns invoice JSON status 200 extracted private customer PII.",
                "vulnerabilities": [{
                    "type": "IDOR",
                    "url": "https://api.acme.com/api/v1/invoices/42",
                    "evidence": "status 200 returned private invoice JSON",
                    "poc_curl": "curl -s https://api.acme.com/api/v1/invoices/42",
                }],
            },
            target_url="https://api.acme.com/api/v1/invoices/42",
            steps_taken=2,
            observed_evidence=[{"url": "https://api.acme.com/api/v1/invoices/42", "status_code": 200}],
        )
        gate = CriticGate(enabled=True, inference_fn=fake_critic)
        reviewed = gate.evaluate(report, program_intel=stored)
        self.assertEqual(reviewed.verdict, "HIGH")
        self.assertIn("PROGRAM TRIAGER HISTORY", captured_prompts[0])
        self.assertIn("Insecure Direct Object Reference (IDOR)", captured_prompts[0])


if __name__ == "__main__":
    unittest.main()
