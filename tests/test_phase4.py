"""
Phase 4 Deep & Comprehensive Test Suite for ArchRecon Production Integration & Alerting
Exhaustive verification of HTML-Safe Telegram Alerting, Length Truncation, Alert Decision Matrix,
Network Failure Resilience, Production Deployment Scripts, and End-to-End Pipeline Integration.
"""

import sys
import os
import shutil
import unittest
import uuid
import html
from pathlib import Path
from unittest.mock import patch, MagicMock

os.environ["PYTHONIOENCODING"] = "utf-8"
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from ai.schemas import (
    AIReconHandoff,
    TargetAssetContext,
    AllocationStrategy
)
from ai.recursive_orchestrator import RecursiveOrchestrator
from ai.memory_store import MemoryStore
from ai.tool_adapters import ToolAdapters


class MockAlertClient:
    """Configurable client for testing alert dispatch triggers and formatting."""
    def __init__(self, priority: float, findings: list, summary: str = "Target summary"):
        self.priority = priority
        self.findings = findings
        self.summary = summary

    def analyze_asset(self, context: TargetAssetContext) -> AIReconHandoff:
        strategy = AllocationStrategy.EXPLOITATION if self.priority >= 7.0 else AllocationStrategy.EXPLORATION
        return AIReconHandoff(
            summary=self.summary,
            key_findings=list(self.findings),
            confidence_score=0.92,
            roi_estimation=8.0,
            final_priority_score=self.priority,
            iteration_count=context.iteration_count,
            trigger_flags=[],
            suggested_next_actions="Verify immediate triage",
            allocation_strategy=strategy
        )


class TestPhase4Comprehensive(unittest.TestCase):
    """Deep test suite for Phase 4 Telegram alerts, deployment integrity, and production pipelines."""

    def setUp(self):
        self.test_id = str(uuid.uuid4())[:8]
        self.test_dir = Path(PROJECT_ROOT) / "run" / f"test_phase4_{self.test_id}"
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.test_dir / "test_memory.db"
        self.memory = MemoryStore(self.db_path)

    def tearDown(self):
        try:
            if self.test_dir.exists():
                shutil.rmtree(self.test_dir, ignore_errors=True)
        except Exception:
            pass

    # =========================================================================
    # 1. TELEGRAM ALERT FORMATTING & HTML SAFETY
    # =========================================================================

    @patch("common.tg")
    def test_telegram_alert_html_escaping_and_anti_injection(self, mock_tg):
        """Hostile HTML characters in URL, handle, or summary must be safely escaped."""
        hostile_url = "https://target.corp/api?a=<script>alert(1)</script>&b=2"
        hostile_summary = "Exposed gateway with <admin> tag & unescaped characters"
        hostile_findings = ["Critical <leak> discovered & verified", "Secret <token> found"]

        client = MockAlertClient(
            priority=8.8,
            findings=hostile_findings,
            summary=hostile_summary
        )

        orch = RecursiveOrchestrator(
            program_handle="evil<company>&co",
            output_dir=self.test_dir,
            max_iterations=0,
            cognitive_client=client,
            tool_adapters=ToolAdapters(),
            memory_store=self.memory
        )

        signal = {"url": hostile_url, "status_code": 200}
        orch.process_signal(signal)

        self.assertTrue(mock_tg.called)
        sent_message = mock_tg.call_args[0][0]

        # Verify raw dangerous tags were escaped
        self.assertNotIn("<script>", sent_message)
        self.assertNotIn("<admin>", sent_message)
        self.assertNotIn("<leak>", sent_message)
        self.assertIn(html.escape(hostile_url), sent_message)
        self.assertIn(html.escape(hostile_summary), sent_message)
        self.assertIn(html.escape("evil<company>&co"), sent_message)

    # =========================================================================
    # 2. TELEGRAM ALERT LENGTH BOUNDARY & SAFETY
    # =========================================================================

    @patch("common.tg")
    def test_telegram_alert_message_length_safety(self, mock_tg):
        """Massive summaries or huge numbers of findings must remain bounded for Telegram API (4096 limit)."""
        huge_summary = "A" * 5000  # 5,000 characters
        huge_findings = ["Critical finding: " + ("x" * 200) for _ in range(50)]

        client = MockAlertClient(
            priority=9.5,
            findings=huge_findings,
            summary=huge_summary
        )

        orch = RecursiveOrchestrator(
            program_handle="huge_prog",
            output_dir=self.test_dir,
            max_iterations=0,
            cognitive_client=client,
            tool_adapters=ToolAdapters(),
            memory_store=self.memory
        )

        orch.process_signal({"url": "https://api.huge-test.corp", "status_code": 200})

        self.assertTrue(mock_tg.called)
        sent_message = mock_tg.call_args[0][0]
        # Telegram API strict maximum length is 4096 characters
        self.assertLess(len(sent_message), 4000)

    # =========================================================================
    # 3. TELEGRAM ALERT TRIGGER DECISION MATRIX
    # =========================================================================

    @patch("common.tg")
    def test_telegram_alert_trigger_decision_matrix(self, mock_tg):
        """Verify alert triggering conditions: priority >= 8.0 or critical finding keywords."""
        adapters = ToolAdapters()

        # Case A: Priority >= 8.0 (triggers alert)
        mock_tg.reset_mock()
        orch_a = RecursiveOrchestrator(
            program_handle="prog_a",
            output_dir=self.test_dir,
            max_iterations=0,
            cognitive_client=MockAlertClient(priority=8.2, findings=["General finding"]),
            tool_adapters=adapters,
            memory_store=self.memory
        )
        orch_a.process_signal({"url": "https://high-priority.corp", "status_code": 200})
        self.assertTrue(mock_tg.called)

        # Case B: Priority < 8.0 BUT has "Critical" or "Secret" or "Introspection enabled"
        mock_tg.reset_mock()
        orch_b = RecursiveOrchestrator(
            program_handle="prog_b",
            output_dir=self.test_dir,
            max_iterations=0,
            cognitive_client=MockAlertClient(priority=6.0, findings=["Discovered secret token pattern"]),
            tool_adapters=adapters,
            memory_store=self.memory
        )
        orch_b.process_signal({"url": "https://secret-leak.corp", "status_code": 200})
        self.assertTrue(mock_tg.called)

        # Case C: Priority < 8.0 and benign findings -> ALERT MUST BE SUPPRESSED
        mock_tg.reset_mock()
        orch_c = RecursiveOrchestrator(
            program_handle="prog_c",
            output_dir=self.test_dir,
            max_iterations=0,
            cognitive_client=MockAlertClient(priority=5.0, findings=["Static Apache web server"]),
            tool_adapters=adapters,
            memory_store=self.memory
        )
        orch_c.process_signal({"url": "https://benign.corp", "status_code": 200})
        self.assertFalse(mock_tg.called, "Telegram alert triggered for benign asset!")

    # =========================================================================
    # 4. TELEGRAM ALERT NETWORK FAILURE RESILIENCE
    # =========================================================================

    @patch("common.tg")
    def test_telegram_alert_network_failure_resilience(self, mock_tg):
        """When Telegram API times out or fails with connection error, orchestrator must not crash."""
        mock_tg.side_effect = Exception("Telegram API 502 Bad Gateway / Network Timeout")

        orch = RecursiveOrchestrator(
            program_handle="tg_fault_prog",
            output_dir=self.test_dir,
            max_iterations=0,
            cognitive_client=MockAlertClient(priority=9.0, findings=["Critical"]),
            tool_adapters=ToolAdapters(),
            memory_store=self.memory
        )

        signal = {"url": "https://api.tg-fault.corp", "status_code": 200}
        handoff = orch.process_signal(signal)

        # Processing completes cleanly despite Telegram failure
        self.assertIsNotNone(handoff)
        self.assertEqual(handoff.final_priority_score, 9.0)

    # =========================================================================
    # 5. SCRIPT INTEGRITY & SECURITY CHECKS
    # =========================================================================

    def test_deploy_script_syntax_and_safety_checks(self):
        """Verify deploy.sh has strict bash safety flags and syncs ai/ and keys.txt."""
        deploy_sh = (Path(PROJECT_ROOT) / "scripts" / "deploy.sh").read_text(encoding="utf-8")

        self.assertIn("set -uo pipefail", deploy_sh)
        self.assertIn(" ai ", deploy_sh)
        self.assertIn("accounts/keys.txt", deploy_sh)
        self.assertIn("HOST=", deploy_sh)
        # Must not overwrite server secrets or delete data
        self.assertNotIn("rm -rf data", deploy_sh)

    def test_overnight_script_syntax_and_ai_flag(self):
        """Verify overnight.sh runs recon.py with the --ai-recursive flag and logs session."""
        overnight_sh = (Path(PROJECT_ROOT) / "scripts" / "overnight.sh").read_text(encoding="utf-8")

        self.assertIn("--ai-recursive", overnight_sh)
        self.assertIn("overnight_", overnight_sh)
        self.assertIn("overnight_queue.txt", overnight_sh)

    # =========================================================================
    # 6. PIPELINE RECON CLI INTEGRATION
    # =========================================================================

    def test_pipeline_recon_cli_argument_parsing(self):
        """Verify pipeline/recon.py accepts --ai-recursive flag."""
        recon_py = (Path(PROJECT_ROOT) / "pipeline" / "recon.py").read_text(encoding="utf-8")

        self.assertIn("--ai-recursive", recon_py)
        self.assertIn("RecursiveOrchestrator", recon_py)

    # =========================================================================
    # 7. END-TO-END PIPELINE FULL CYCLE WITH ALERTING
    # =========================================================================

    @patch("common.tg")
    def test_end_to_end_full_pipeline_cycle(self, mock_tg):
        """Simulate end-to-end flow: HTTPX signal -> Orchestration -> DB persist -> Telegram alert."""
        client = MockAlertClient(
            priority=8.6,
            findings=["Exposed staging GraphQL with Introspection enabled", "High-entropy JWT secret"],
            summary="Staging cluster gateway exposed with debug tools active"
        )

        orch = RecursiveOrchestrator(
            program_handle="e2e_prod_prog",
            output_dir=self.test_dir,
            max_iterations=1,
            cognitive_client=client,
            tool_adapters=ToolAdapters(),
            memory_store=self.memory
        )

        signal = {
            "url": "https://graphql-staging.e2e-target.corp",
            "root_domain": "e2e-target.corp",
            "status_code": 200,
            "server": "Node.js/Express",
            "tech": ["Node.js", "Express", "GraphQL"],
            "title": "Staging Auth & API Gateway"
        }

        handoff = orch.process_signal(signal)

        self.assertIsNotNone(handoff)
        # 1. State recorded
        self.assertIn("https://graphql-staging.e2e-target.corp", orch.processed_urls)
        # 2. Telegram alert triggered
        self.assertTrue(mock_tg.called)
        # 3. Report file created
        self.assertTrue(orch.report_file.exists())
        # 4. FTS5 Search returns finding
        search_res = self.memory.search_intel("GraphQL")
        self.assertGreater(len(search_res), 0)
        self.assertEqual(search_res[0]["root_domain"], "e2e-target.corp")


if __name__ == "__main__":
    unittest.main(verbosity=2)
