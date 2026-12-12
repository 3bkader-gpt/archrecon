"""
Phase 10 Security & RoE Hardening Test Suite:
  1. Fail-closed Policy & Scope Gates (unknown/restricted/forbidden & out-of-scope).
  2. RoE Numeric Rate-Limit Extraction & Enforcement.
  3. Human Review Banner & Out-of-Scope Detection in Report Drafts.
  4. Secret Redaction before SQLite / JSONL / Markdown persistence.
  5. OpSec-Safe Telegram Alerts (redacted secrets & no raw exploit curl leakage).
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, MagicMock

import sys
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Synthetic Stripe-shaped value for redaction tests. Not a real key.
STRIPE_TEST_KEY = "sk_" + "live_" + "51H8abcdef1234567890ghijk"

import common
from ai.sanitization import redact_sensitive_text
from ai.memory_store import MemoryStore
from ai.tactical_executor import TacticalExecutor, VerifiedPoC
from ai.agent_tools import fuzz_parameters, http_probe, run_shell_command
from ai.agent_loop import AgentReport, AutonomousAgentOrchestrator
from ai.critic_gate import CriticGate
from ai.report_drafts import verify_asset_in_scope, generate_critic_verified_draft
from pipeline.parse_targets import parse_h1_program


class TestPhase10SecurityHardening(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _write_targets(self, records):
        out_dir = self.tmp / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        tfile = out_dir / "targets.jsonl"
        tfile.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
        return out_dir

    # ------------------------------------------------------------------
    # 1. RoE Rate-Limit Parsing + Fail-Closed Parser Defaults
    # ------------------------------------------------------------------
    def test_policy_rate_limit_extraction_and_parser_flags(self):
        self.assertEqual(common.extract_policy_rate_limit("Limit to 5 requests per second"), 5.0)
        self.assertEqual(common.extract_policy_rate_limit("Do not exceed 2 req/s or 60 rpm."), 1.0)
        self.assertIsNone(common.extract_policy_rate_limit("Happy hacking, keep it respectful."))

        raw_unknown = {
            "handle": "unk_prog",
            "name": "Unknown Prog",
            "policy": "Keep traffic below 3 requests per second.",
            "offers_bounties": True,
            "state": "public_mode",
            "structured_scopes": [
                {"asset_type": "WILDCARD", "asset_identifier": "*.unk.com", "eligible_for_submission": True},
                {"asset_type": "URL", "asset_identifier": "payments.unk.com", "eligible_for_submission": False},
            ],
        }
        parsed = parse_h1_program(raw_unknown)
        self.assertEqual(parsed["automation_policy"], "unknown")
        self.assertEqual(parsed["recon_mode"], "probe")
        self.assertFalse(parsed["active_fuzz_allowed"])
        self.assertEqual(parsed["rate_limit_rps"], 3.0)
        self.assertIn("payments.unk.com", parsed["out_of_scope"])

        with patch.dict(os.environ, {"ARCHRECON_STRICT_UNKNOWN_PASSIVE": "1"}):
            strict_parsed = parse_h1_program(raw_unknown)
            self.assertEqual(strict_parsed["recon_mode"], "passive")
            self.assertFalse(strict_parsed["active_fuzz_allowed"])

    # ------------------------------------------------------------------
    # 2. Strict Policy & Scope Gates Across Agent Tools & TacticalExecutor
    # ------------------------------------------------------------------
    def test_strict_policy_and_scope_gates(self):
        out_dir = self._write_targets([
            {
                "handle": "prog_unknown",
                "automation_policy": "unknown",
                "recon_mode": "probe",
                "active_fuzz_allowed": False,
                "root_domains": ["unk.com"],
                "wildcards": ["*.unk.com"],
                "out_of_scope": ["payments.unk.com"],
            },
            {
                "handle": "prog_restricted",
                "automation_policy": "restricted",
                "recon_mode": "probe",
                "active_fuzz_allowed": False,
                "rate_limit_rps": 2.0,
                "root_domains": ["rest.com"],
                "wildcards": ["*.rest.com"],
            },
            {
                "handle": "prog_forbidden",
                "automation_policy": "forbidden",
                "recon_mode": "passive",
                "active_fuzz_allowed": False,
                "root_domains": ["forb.com"],
            },
            {
                "handle": "prog_allowed",
                "automation_policy": "allowed",
                "recon_mode": "full",
                "active_fuzz_allowed": True,
                "rate_limit_rps": 4.0,
                "root_domains": ["allow.com"],
                "wildcards": ["*.allow.com"],
                "out_of_scope": ["*.checkout.allow.com"],
            },
        ])

        with patch.object(common, "OUT", out_dir):
            # Active fuzz denied on unknown, restricted, forbidden, and OOS targets
            self.assertFalse(common.check_action_policy("active_fuzz", "prog_unknown", "https://api.unk.com")["allowed"])
            self.assertFalse(common.check_action_policy("active_fuzz", "prog_restricted", "https://api.rest.com")["allowed"])
            self.assertFalse(common.check_action_policy("active_fuzz", "prog_forbidden", "https://api.forb.com")["allowed"])
            self.assertFalse(common.check_action_policy("active_fuzz", "prog_allowed", "https://pay.checkout.allow.com")["allowed"])
            self.assertFalse(common.check_action_policy("active_fuzz", "prog_allowed", "https://attacker.unrelated.com")["allowed"])

            ok_allowed = common.check_action_policy("active_fuzz", "prog_allowed", "https://api.allow.com")
            self.assertTrue(ok_allowed["allowed"])
            self.assertEqual(ok_allowed["effective_rps"], 4.0)

            # Explicit fuzz_parameters calls must fail closed without touching requests.get
            with patch("ai.agent_tools.requests.get") as mock_get:
                res1 = fuzz_parameters("https://api.unk.com/search", ["q"], program_handle="prog_unknown")
                res2 = fuzz_parameters("https://pay.checkout.allow.com/v1", ["id"], program_handle="prog_allowed")
                self.assertEqual(res1["status"], "policy_blocked")
                self.assertEqual(res2["status"], "policy_blocked")
                mock_get.assert_not_called()

            # Active shell scanners must be blocked for restricted/unknown, read tools checked for forbidden
            sh_blocked = run_shell_command("ffuf -u https://api.rest.com/FUZZ -w words.txt", program_handle="prog_restricted")
            self.assertEqual(sh_blocked["status"], "policy_blocked")

            probe_forb = http_probe("https://forb.com", program_handle="prog_forbidden")
            self.assertEqual(probe_forb["status"], "policy_blocked")

            # TacticalExecutor refuses unknown/restricted programs cleanly
            exe = TacticalExecutor(rate_limit_delay=0.0)
            handoff = SimpleNamespace(key_findings=[], final_priority_score=8.0)
            with patch.object(exe, "execute_403_bypass") as m_byp, patch.object(exe, "probe_sensitive_surface") as m_prb:
                tac_res = exe.execute_tactical_plan(
                    "https://api.unk.com/admin", {"status_code": 403}, handoff, program_handle="prog_unknown"
                )
                self.assertEqual(tac_res, [])
                m_byp.assert_not_called()
                m_prb.assert_not_called()

    # ------------------------------------------------------------------
    # 3. Secret Redaction & OpSec-Safe Telegram Alerts
    # ------------------------------------------------------------------
    def test_secret_redaction_across_persistence_and_telegram(self):
        raw = (
            "curl -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.secret_sig_999' "
            "-H 'Cookie: sessionid=supersecretcookie12345' "
            "AWS=AKIAIOSFODNN7EXAMPLE STRIPE=" + STRIPE_TEST_KEY
        )
        red = redact_sensitive_text(raw)
        self.assertNotIn("secret_sig_999", red)
        self.assertNotIn("supersecretcookie12345", red)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", red)
        self.assertNotIn(STRIPE_TEST_KEY, red)

        # MemoryStore redacts summary & raw secrets
        db_path = self.tmp / "state" / "mem.db"
        ms = MemoryStore(db_path=db_path)
        ms.store_asset_intel(
            target_url="https://api.example.com/config",
            root_domain="example.com",
            program_handle="example",
            status_code=200,
            summary="Exposed key AKIAIOSFODNN7EXAMPLE with Cookie: sessionid=abc987secretval",
            secrets=[STRIPE_TEST_KEY],
        )
        hits = ms.search_intel("config")
        self.assertTrue(hits)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", hits[0]["summary"])
        self.assertNotIn("abc987secretval", hits[0]["summary"])
        with ms._get_connection() as conn:
            sec_rows = [r["entity_value"] for r in conn.execute("SELECT entity_value FROM extracted_entities").fetchall()]
        self.assertTrue(sec_rows)
        for v in sec_rows:
            self.assertNotIn(STRIPE_TEST_KEY, v)

        # TacticalExecutor redacts persisted PoCs & omits raw curl/tokens from Telegram
        exe = TacticalExecutor(rate_limit_delay=0.0)
        poc = VerifiedPoC(
            poc_id="poc_1",
            target_url="https://api.example.com/admin",
            vulnerability_type="403_bypass",
            curl_command="curl -H 'Authorization: Bearer secret_bearer_tok_12345' -H 'Cookie: session=mysecret999' https://api.example.com/admin",
            status_code=200,
            response_evidence="Admin secret AKIAIOSFODNN7EXAMPLE leaked",
            verified_at="2026-11-13T00:00:00Z",
        )
        out_dir = self.tmp / "recon" / "example"
        exe._record_poc(poc, "example", out_dir)
        recorded = (out_dir / "verified_pocs.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("secret_bearer_tok_12345", recorded)
        self.assertNotIn("mysecret999", recorded)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", recorded)

        sent_tg = []
        with patch("common.tg", side_effect=lambda m: sent_tg.append(m) or True):
            exe._dispatch_poc_alert(poc, "example")
        self.assertEqual(len(sent_tg), 1)
        self.assertIn("[VERIFIED POC]", sent_tg[0])
        self.assertIn("Reproduction PoC", sent_tg[0])
        self.assertNotIn("secret_bearer_tok_12345", sent_tg[0])
        self.assertNotIn("mysecret999", sent_tg[0])
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", sent_tg[0])

        # AgentLoop redacts stored JSONL/Markdown and Telegram alerts
        orch = AutonomousAgentOrchestrator(
            program_handle="example",
            output_dir=out_dir,
            agent_brain=MagicMock(),
            critic_gate=MagicMock(spec=CriticGate),
        )
        rep = AgentReport(
            {
                "verdict": "HIGH",
                "summary": "Found leaked token Bearer super_secret_bearer_token_999 in admin endpoint",
                "confidence": 0.9,
                "vulnerabilities": [
                    {
                        "type": "Auth Bypass",
                        "url": "https://api.example.com/admin",
                        "evidence": "Cookie: session=cookie_leak_secret_888",
                        "poc_curl": "curl -H 'Authorization: Bearer super_secret_bearer_token_999' https://api.example.com/admin",
                    }
                ],
            },
            "https://api.example.com/admin",
            3,
        )
        orch._persist_report(rep, 8.5)
        rep_txt = (out_dir / "agent_reports.jsonl").read_text(encoding="utf-8")
        md_txt = (out_dir / "ai_recon_report.md").read_text(encoding="utf-8")
        self.assertNotIn("super_secret_bearer_token_999", rep_txt)
        self.assertNotIn("cookie_leak_secret_888", rep_txt)
        self.assertNotIn("super_secret_bearer_token_999", md_txt)

    # ------------------------------------------------------------------
    # 4. Human Review Banner + OOS Scope Check in Report Drafts
    # ------------------------------------------------------------------
    def test_human_review_gate_and_oos_check_in_drafts(self):
        out_dir = self._write_targets([
            {
                "handle": "acme",
                "offers_bounties": True,
                "max_bounty": 5000,
                "automation_policy": "allowed",
                "root_domains": ["acme.com"],
                "wildcards": ["*.acme.com"],
                "out_of_scope": ["marketing.acme.com"],
            }
        ])
        with patch.object(common, "OUT", out_dir), patch("ai.report_drafts.OUT", out_dir):
            oos = verify_asset_in_scope("https://marketing.acme.com/login", "acme")
            self.assertEqual(oos["status"], "OUT_OF_SCOPE_WARNING")
            ok = verify_asset_in_scope("https://api.acme.com/v1/users", "acme")
            self.assertEqual(ok["status"], "IN_SCOPE")

            rep = AgentReport(
                {
                    "verdict": "HIGH",
                    "summary": "Unauthorized access to user records on api.acme.com.",
                    "confidence": 0.92,
                    "attack_chain": ["GET /v1/users/42 returned PII"],
                    "vulnerabilities": [
                        {
                            "type": "IDOR",
                            "url": "https://api.acme.com/v1/users/42",
                            "evidence": "Returned user email for id=42",
                            "poc_curl": "curl -H 'Authorization: Bearer tok_live_secret_1234567890' https://api.acme.com/v1/users/42",
                        }
                    ],
                },
                "https://api.acme.com/v1/users/42",
                2,
            )
            rep.critic_review = {"verdict": "CONFIRMED", "critic_model": "mock-critic", "attacker_impact": "Reads any user's profile."}
            draft_path = generate_critic_verified_draft(rep, "acme", self.tmp / "recon" / "acme")
            content = draft_path.read_text(encoding="utf-8")
            self.assertIn("HUMAN REVIEW REQUIRED", content)
            self.assertNotIn("tok_live_secret_1234567890", content)


if __name__ == "__main__":
    unittest.main()
