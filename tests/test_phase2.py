"""
Phase 2 Deep & Comprehensive Test Suite for ArchRecon Autonomous Recursive Recon Layer
Exhaustive verification of ToolAdapters (JS AST analysis, GraphQL Introspection, Shadow API Mapping),
Multi-Cycle Geometric Decay, State Persistence & Crash Recovery, Deduplication, and Ledger Integrity.
"""

import sys
import os
import json
import shutil
import unittest
import uuid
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
    AllocationStrategy,
    SignalMetrics
)
from ai.tool_adapters import ToolAdapters
from ai.recursive_orchestrator import RecursiveOrchestrator


class MockAutonomousClient:
    """Configurable mock cognitive client for simulating diverse target outcomes."""
    def __init__(self, priority: float = 8.5, strategy: AllocationStrategy = AllocationStrategy.EXPLOITATION, flags=None):
        self.priority = priority
        self.strategy = strategy
        self.flags = flags or ["deep_js_analysis", "graphql_introspection_probe"]
        self.call_count = 0

    def analyze_asset(self, context: TargetAssetContext) -> AIReconHandoff:
        self.call_count += 1
        return AIReconHandoff(
            summary=f"Mock evaluation for {context.target_url}",
            key_findings=["JWT endpoint discovered", "Candidate internal admin route"],
            confidence_score=0.92,
            roi_estimation=8.0,
            final_priority_score=self.priority,
            iteration_count=context.iteration_count,
            trigger_flags=self.flags,
            suggested_next_actions="Execute active recursive probes",
            allocation_strategy=self.strategy
        )


class TestPhase2Comprehensive(unittest.TestCase):
    """Deep test suite for Phase 2 ToolAdapters, Recursive Orchestrator, and State Persistence."""

    def setUp(self):
        self.test_id = str(uuid.uuid4())[:8]
        self.test_dir = Path(PROJECT_ROOT) / "run" / f"test_phase2_{self.test_id}"
        self.test_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        if self.test_dir.exists():
            shutil.rmtree(self.test_dir, ignore_errors=True)

    # =========================================================================
    # 1. TOOL ADAPTERS: DEEP JS ANALYSIS & ENTROPY EXTRACTION
    # =========================================================================

    def test_tool_adapters_extract_js_signals(self):
        """Verify extraction of routes and high-entropy secrets from raw JavaScript source code."""
        adapters = ToolAdapters()
        findings = []
        high_entropy = []
        endpoints = set()

        sample_bundle = """
        // Webpack application bundle
        const API_V1 = '/api/v1/auth/session';
        const INTERNAL_ROUTE = '/internal/admin/metrics';
        const GRAPHQL_PATH = '/v2/graphql';
        const config = {
            stripeKey: "pk_live_51ABCDEF1234567890abcdef1234567890",
            jwtSecret: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.xyz987",
            ignoredText: "simple_short_word"
        };
        """
        adapters._extract_js_signals(sample_bundle, findings, high_entropy, endpoints)

        self.assertIn("/api/v1/auth/session", endpoints)
        self.assertIn("/internal/admin/metrics", endpoints)
        self.assertIn("/v2/graphql", endpoints)
        self.assertGreater(len(high_entropy), 0)
        self.assertGreater(len(findings), 0)
        self.assertTrue(any("entropy=" in s for s in high_entropy))

    @patch("requests.get")
    def test_tool_adapters_deep_js_analysis_html_parsing(self, mock_get):
        """Verify deep_js_analysis fetches HTML, parses <script src="...">, and fetches scripts."""
        html_response = MagicMock()
        html_response.headers = {"Content-Type": "text/html; charset=utf-8"}
        html_response.text = """
        <html>
            <head>
                <script src="/static/js/main.chunk.js"></script>
                <script src="https://cdn.example.com/app.bundle.js"></script>
            </head>
            <body><h1>Target App</h1></body>
        </html>
        """

        js_response = MagicMock()
        js_response.headers = {"Content-Type": "application/javascript"}
        js_response.text = """
        const API_ENDPOINT = '/api/v2/payments';
        const SECRET = 'sk_test_live_entropy_token_998877665544332211';
        """

        mock_get.side_effect = [html_response, js_response, js_response]

        adapters = ToolAdapters()
        result = adapters.run_deep_js_analysis("https://target.com/app")

        self.assertEqual(result["flag"], "deep_js_analysis")
        self.assertEqual(result["status"], "success")
        self.assertIn("/api/v2/payments", result["discovered_endpoints"])
        self.assertGreater(len(result["high_entropy_secrets"]), 0)
        self.assertIn("JS Analysis complete", result["high_signal_evidence"])

    @patch("requests.get")
    def test_tool_adapters_deep_js_analysis_network_error_resilience(self, mock_get):
        """When target returns network timeout or 500 error, adapter must return error cleanly."""
        mock_get.side_effect = Exception("Connection Refused / Network Timeout")

        adapters = ToolAdapters()
        result = adapters.run_deep_js_analysis("https://unreachable-target.corp")

        self.assertEqual(result["flag"], "deep_js_analysis")
        self.assertEqual(result["status"], "error")
        self.assertIn("Connection Refused", result["error"])
        self.assertEqual(result["findings"], [])

    # =========================================================================
    # 2. TOOL ADAPTERS: GRAPHQL INTROSPECTION PROBE MATRIX
    # =========================================================================

    @patch("requests.post")
    def test_tool_adapters_graphql_introspection_vulnerable(self, mock_post):
        """When GraphQL endpoint returns __schema, adapter flags vulnerable status."""
        vulnerable_resp = MagicMock()
        vulnerable_resp.status_code = 200
        vulnerable_resp.text = json.dumps({
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "types": [{"name": "User"}, {"name": "Admin"}]
                }
            }
        })
        mock_post.return_value = vulnerable_resp

        adapters = ToolAdapters()
        result = adapters.run_graphql_introspection("https://api.example.com")

        self.assertEqual(result["flag"], "graphql_introspection_probe")
        self.assertEqual(result["status"], "vulnerable")
        self.assertIn("CRITICAL: Full GraphQL Introspection", result["high_signal_evidence"])
        self.assertTrue(mock_post.called)

    @patch("requests.post")
    def test_tool_adapters_graphql_introspection_safe_and_forbidden(self, mock_post):
        """When endpoint returns 403, 404, or non-schema HTML, adapter flags safe status."""
        forbidden_resp = MagicMock()
        forbidden_resp.status_code = 403
        forbidden_resp.text = "Forbidden"
        mock_post.return_value = forbidden_resp

        adapters = ToolAdapters()
        result = adapters.run_graphql_introspection("https://secure.example.com")

        self.assertEqual(result["flag"], "graphql_introspection_probe")
        self.assertEqual(result["status"], "safe")
        self.assertIn("No open GraphQL introspection", result["findings"][0])

    # =========================================================================
    # 3. TOOL ADAPTERS: SHADOW API MAPPING & ROBOTS/SWAGGER
    # =========================================================================

    @patch("requests.get")
    def test_tool_adapters_shadow_api_mapping_robots_and_swagger(self, mock_get):
        """Verify extraction of hidden routes from robots.txt Disallow entries and Swagger docs."""
        robots_resp = MagicMock()
        robots_resp.status_code = 200
        robots_resp.text = "User-agent: *\nDisallow: /admin-internal/\nDisallow: /api/v1/private/\nDisallow: /\nAllow: /public/\n# Comment"

        swagger_resp = MagicMock()
        swagger_resp.status_code = 200
        swagger_resp.text = '{"swagger": "2.0", "paths": {}}'

        not_found = MagicMock()
        not_found.status_code = 404

        mock_get.side_effect = [robots_resp, not_found, swagger_resp, not_found]

        adapters = ToolAdapters()
        result = adapters.run_shadow_api_mapping("https://api.example.com")

        self.assertEqual(result["flag"], "shadow_api_mapping")
        self.assertEqual(result["status"], "success")
        self.assertIn("/admin-internal/", result["discovered_routes"])
        self.assertIn("/api/v1/private/", result["discovered_routes"])
        self.assertIn("API_DOCS:/swagger.json", result["discovered_routes"])
        self.assertNotIn("/", result["discovered_routes"])

    def test_tool_adapters_secret_validation_and_dispatch(self):
        """Verify safe dispatching and unrecognized flag handling."""
        adapters = ToolAdapters()
        res_secret = adapters.execute_flag("secret_validation", "https://api.target.com")
        self.assertEqual(res_secret["status"], "passive_check_complete")

        res_unknown = adapters.execute_flag("unrecognized_flag_123", "https://api.target.com")
        self.assertEqual(res_unknown["status"], "unsupported_flag")

    # =========================================================================
    # 4. RECURSIVE ORCHESTRATOR: MULTI-CYCLE GEOMETRIC DECAY
    # =========================================================================

    def test_recursive_orchestrator_multi_cycle_geometric_decay(self):
        """Verify recursive loop applies geometric decay over cycles and halts when < 6.5."""
        # Initial score 9.0:
        # Iteration 1: 9.0 * 0.85 = 7.65
        # Iteration 2: 7.65 * 0.85 = 6.503
        # Iteration 3: 6.503 * 0.85 = 5.527
        # Next check: 5.527 < 6.5 -> loop halts
        mock_client = MockAutonomousClient(priority=9.0)
        adapters = ToolAdapters()
        adapters.execute_flag = MagicMock(return_value={
            "flag": "mock_flag",
            "status": "success",
            "findings": ["New endpoint discovered"],
            "high_signal_evidence": "Evidence found in cycle"
        })

        orchestrator = RecursiveOrchestrator(
            program_handle="decay_prog",
            output_dir=self.test_dir,
            max_iterations=5,
            decay_delta=0.15,
            cognitive_client=mock_client,
            tool_adapters=adapters
        )

        signal = {
            "url": "https://api.decay-test.corp",
            "status_code": 200,
            "server": "nginx",
            "tech": ["Express", "Node.js"]
        }

        handoff = orchestrator.process_signal(signal)
        self.assertIsNotNone(handoff)

        # Halts at iteration 3
        self.assertEqual(handoff.iteration_count, 3)
        self.assertAlmostEqual(handoff.final_priority_score, 5.527, places=2)
        self.assertEqual(handoff.allocation_strategy, AllocationStrategy.EXPLORATION)
        self.assertIn("Iteration 1 discovered", handoff.summary)
        self.assertIn("Iteration 2 discovered", handoff.summary)

    # =========================================================================
    # 5. STATE PERSISTENCE, CRASH RECOVERY, AND DEDUPLICATION
    # =========================================================================

    def test_recursive_orchestrator_state_persistence_and_reboot_resilience(self):
        """Orchestrator must save completed targets to disk and reload them upon reboot."""
        mock_client = MockAutonomousClient(priority=5.5, strategy=AllocationStrategy.EXPLORATION)
        adapters = ToolAdapters()

        # Run 1: process asset
        orch1 = RecursiveOrchestrator(
            program_handle="state_prog",
            output_dir=self.test_dir,
            cognitive_client=mock_client,
            tool_adapters=adapters
        )
        signal = {"url": "https://dashboard.state-test.corp", "status_code": 200}
        h1 = orch1.process_signal(signal)
        self.assertIsNotNone(h1)
        self.assertTrue(orch1.state_file.exists())

        # Verify state.json contains completed targets
        state_data = json.loads(orch1.state_file.read_text(encoding="utf-8"))
        self.assertIn("https://dashboard.state-test.corp", state_data.get("completed_targets", []))

        # Run 2: instantiate fresh orchestrator instance on same directory (simulating process restart)
        orch2 = RecursiveOrchestrator(
            program_handle="state_prog",
            output_dir=self.test_dir,
            cognitive_client=mock_client,
            tool_adapters=adapters
        )
        self.assertIn("https://dashboard.state-test.corp", orch2.processed_urls)

        # Processing same asset again must be skipped (returns None)
        h2 = orch2.process_signal(signal)
        self.assertIsNone(h2)

    # =========================================================================
    # 6. STRATEGY ALLOCATION & LEDGER INTEGRITY
    # =========================================================================

    def test_recursive_orchestrator_exploration_and_discard_workflows(self):
        """Verify exploration and discard targets are logged without executing recursive cycles."""
        # 1. Exploration target
        explore_client = MockAutonomousClient(priority=5.0, strategy=AllocationStrategy.EXPLORATION, flags=[])
        orch = RecursiveOrchestrator(
            program_handle="strategy_prog",
            output_dir=self.test_dir,
            cognitive_client=explore_client,
            tool_adapters=ToolAdapters()
        )
        h_exp = orch.process_signal({"url": "https://marketing.target.corp", "status_code": 200})
        self.assertEqual(h_exp.iteration_count, 0)
        self.assertEqual(h_exp.allocation_strategy, AllocationStrategy.EXPLORATION)

        # 2. Discard target
        discard_client = MockAutonomousClient(priority=2.5, strategy=AllocationStrategy.DISCARD, flags=[])
        orch_discard = RecursiveOrchestrator(
            program_handle="strategy_prog",
            output_dir=self.test_dir,
            cognitive_client=discard_client,
            tool_adapters=ToolAdapters()
        )
        h_disc = orch_discard.process_signal({"url": "https://dead.target.corp", "status_code": 404})
        self.assertEqual(h_disc.iteration_count, 0)
        self.assertEqual(h_disc.allocation_strategy, AllocationStrategy.DISCARD)

    def test_recursive_orchestrator_ledger_and_markdown_report_structure(self):
        """Verify jsonl and markdown reports adhere strictly to schemas and formatting."""
        mock_client = MockAutonomousClient(priority=8.2, strategy=AllocationStrategy.EXPLOITATION)
        adapters = ToolAdapters()
        adapters.execute_flag = MagicMock(return_value={"status": "safe", "findings": []})

        orch = RecursiveOrchestrator(
            program_handle="ledger_prog",
            output_dir=self.test_dir,
            max_iterations=1,
            cognitive_client=mock_client,
            tool_adapters=adapters
        )

        orch.process_signal({"url": "https://api.ledger-test.corp", "status_code": 200})

        # 1. Verify JSONL Ledger
        self.assertTrue(orch.handoffs_file.exists())
        lines = [json.loads(l) for l in orch.handoffs_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(lines), 1)
        record = lines[0]
        self.assertEqual(record["target"], "https://api.ledger-test.corp")
        self.assertIn("priority", record)
        self.assertIn("strategy", record)
        self.assertIn("timestamp", record)

        # 2. Verify Markdown Report
        self.assertTrue(orch.report_file.exists())
        md_text = orch.report_file.read_text(encoding="utf-8")
        self.assertIn("# AI Autonomous Cognitive Reconnaissance Report: @ledger_prog", md_text)
        self.assertIn("https://api.ledger-test.corp", md_text)

    # =========================================================================
    # 7. ERROR HANDLING & FAULT INJECTION RESILIENCE
    # =========================================================================

    def test_recursive_orchestrator_handles_cognitive_client_fault(self):
        """When cognitive client throws an unhandled exception, orchestrator must not crash."""
        faulty_client = MagicMock()
        faulty_client.analyze_asset.side_effect = Exception("Inference Network Fatal Socket Error")

        orch = RecursiveOrchestrator(
            program_handle="fault_prog",
            output_dir=self.test_dir,
            cognitive_client=faulty_client,
            tool_adapters=ToolAdapters()
        )

        signal = {"url": "https://fatal-error.target.corp", "status_code": 500}
        handoff = orch.process_signal(signal)

        # Gracefully handled: returns None, does not bubble exception
        self.assertIsNone(handoff)

    def test_recursive_orchestrator_malformed_signals(self):
        """Signals missing URL or containing non-HTTP schemes must be safely ignored."""
        orch = RecursiveOrchestrator(
            program_handle="malformed_prog",
            output_dir=self.test_dir,
            cognitive_client=MockAutonomousClient(),
            tool_adapters=ToolAdapters()
        )

        self.assertIsNone(orch.process_signal({}))
        self.assertIsNone(orch.process_signal({"status_code": 200}))
        self.assertIsNone(orch.process_signal({"url": "javascript:alert(1)"}))
        self.assertIsNone(orch.process_signal({"url": "ftp://files.example.com"}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
