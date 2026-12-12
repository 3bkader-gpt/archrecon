"""
Phase 5 Comprehensive Test Suite for ArchRecon Autonomous Tactical Execution Engine.
Exhaustively tests:
  - 403/WAF Perimeter Bypass (Header rewrites, Path mutations, HTTP Verbs)
  - Block page discrimination (Rejecting fake 200 Cloudflare challenge pages)
  - Sensitive Surface Probing (Spring Boot Actuator, Swagger/OpenAPI, Git leaks)
  - Origin Candidate Sibling Routing
  - Closed-Loop PoC Generation & Emergency Alerting
  - End-to-End Orchestrator Tactical Integration
"""

import os
import sys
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

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from ai.schemas import (
    AIReconHandoff,
    TargetAssetContext,
    AllocationStrategy,
    TacticalActionType,
    VerifiedPoC
)
from ai.tactical_executor import TacticalExecutor
from ai.recursive_orchestrator import RecursiveOrchestrator
from ai.memory_store import MemoryStore
from ai.tool_adapters import ToolAdapters


def make_mock_response(status_code: int, text: str, content: bytes = b"", headers: dict = None):
    mock = MagicMock()
    mock.status_code = status_code
    mock.text = text
    mock.content = content or text.encode("utf-8")
    mock.headers = headers or {}
    return mock


class TestPhase5Comprehensive(unittest.TestCase):
    """Deep test suite for Phase 5 Tactical Execution & Closed-Loop PoC Engine."""

    def setUp(self):
        self.test_id = str(uuid.uuid4())[:8]
        self.test_dir = Path(PROJECT_ROOT) / "run" / f"test_phase5_{self.test_id}"
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.test_dir / "test_memory.db"
        self.memory = MemoryStore(self.db_path)
        self.executor = TacticalExecutor(timeout=2.0, rate_limit_delay=0.0)

    def tearDown(self):
        try:
            if self.test_dir.exists():
                shutil.rmtree(self.test_dir, ignore_errors=True)
        except Exception:
            pass

    # =========================================================================
    # 1. 403 BYPASS: HEADER MUTATIONS
    # =========================================================================

    def test_waf_403_bypass_via_header_rewrite(self):
        """Verify 403 bypass detection when X-Original-URL or X-Forwarded-For yields 200 OK."""
        target = "http://admin.target.corp:8080/admin"

        def mock_request(method, url, headers=None, **kwargs):
            if headers and headers.get("X-Original-URL") == "/":
                return make_mock_response(200, "<html><title>Admin Dashboard</title>Welcome Admin</html>")
            return make_mock_response(403, "Cloudflare 403 Forbidden Block")

        self.executor.session.request = MagicMock(side_effect=mock_request)
        res = self.executor.execute_403_bypass(target)

        self.assertTrue(res.success)
        self.assertEqual(res.status_code, 200)
        self.assertIn("X-Original-URL: /", res.evidence)
        self.assertIsNotNone(res.poc_curl)
        self.assertIn("-H 'X-Original-URL: /'", res.poc_curl)

    # =========================================================================
    # 2. 403 BYPASS: PATH MUTATIONS
    # =========================================================================

    def test_waf_403_bypass_via_path_normalization(self):
        """Verify 403 bypass detection when path normalization (// or /..) succeeds."""
        target = "https://internal.target.corp/api/v1/users"

        def mock_request(method, url, headers=None, **kwargs):
            if url.endswith("//"):
                return make_mock_response(200, '{"users": ["admin", "root"]}', headers={"Content-Type": "application/json"})
            return make_mock_response(403, "Access Denied by WAF")

        self.executor.session.request = MagicMock(side_effect=mock_request)
        res = self.executor.execute_403_bypass(target)

        self.assertTrue(res.success)
        self.assertEqual(res.status_code, 200)
        self.assertIn("double slash", res.evidence)
        self.assertIn("curl", res.poc_curl)

    # =========================================================================
    # 3. FALSE-POSITIVE REJECTION (CLOUDFLARE CHALLENGE PAGES)
    # =========================================================================

    def test_waf_403_bypass_rejects_fake_block_pages(self):
        """Verify that 200 responses containing Cloudflare challenge keywords are NOT flagged as bypasses."""
        target = "https://waf-blocked.target.corp/login"

        def mock_request(method, url, headers=None, **kwargs):
            # Returns 200, but content is an active Cloudflare Captcha / Block challenge!
            return make_mock_response(200, "<html><title>Attention Required! | Cloudflare</title>Ray ID: 123456</html>")

        self.executor.session.request = MagicMock(side_effect=mock_request)
        res = self.executor.execute_403_bypass(target)

        self.assertFalse(res.success)
        self.assertIsNone(res.poc_curl)

    # =========================================================================
    # 4. SENSITIVE SURFACE PROBING: SPRING BOOT ACTUATOR
    # =========================================================================

    def test_sensitive_surface_probe_detects_actuator(self):
        """Verify autonomous discovery of exposed Spring Boot Actuator endpoints."""
        target = "http://api-internal.target.corp:8080"

        def mock_request(method, url, headers=None, **kwargs):
            if "/actuator/health" in url:
                return make_mock_response(200, '{"status":"UP","components":{"db":{"status":"UP"}}}')
            if "/actuator" in url:
                return make_mock_response(200, '{"_links":{"self":{"href":"/actuator"}}}')
            return make_mock_response(404, "Not Found")

        self.executor.session.request = MagicMock(side_effect=mock_request)
        res = self.executor.probe_sensitive_surface(target)

        self.assertTrue(res.success)
        self.assertEqual(res.status_code, 200)
        self.assertIn("Spring Boot Actuator", res.evidence)
        self.assertIn("curl -s -k -i -X GET", res.poc_curl)
        self.assertTrue(any("Actuator" in item for item in res.discovered_items))

    # =========================================================================
    # 5. SENSITIVE SURFACE PROBING: SWAGGER / OPENAPI SPECS
    # =========================================================================

    def test_sensitive_surface_probe_detects_swagger_docs(self):
        """Verify autonomous discovery of exposed Swagger/OpenAPI documentation."""
        target = "https://service.target.corp"

        def mock_request(method, url, headers=None, **kwargs):
            if "/v2/api-docs" in url:
                return make_mock_response(200, '{"swagger":"2.0","info":{"title":"Internal Orders API"}}')
            return make_mock_response(404, "Not Found")

        self.executor.session.request = MagicMock(side_effect=mock_request)
        res = self.executor.probe_sensitive_surface(target)

        self.assertTrue(res.success)
        self.assertEqual(res.status_code, 200)
        self.assertIn("Swagger OpenAPI v2 Spec", res.evidence)
        self.assertIn("/v2/api-docs", res.poc_curl)

    # =========================================================================
    # 6. SENSITIVE SURFACE PROBING: EXPOSED GIT LEAKS
    # =========================================================================

    def test_sensitive_surface_probe_detects_git_leak(self):
        """Verify autonomous discovery of exposed .git repository heads."""
        target = "http://staging.target.corp"

        def mock_request(method, url, headers=None, **kwargs):
            if "/.git/HEAD" in url:
                return make_mock_response(200, "ref: refs/heads/master\n")
            return make_mock_response(404, "Not Found")

        self.executor.session.request = MagicMock(side_effect=mock_request)
        res = self.executor.probe_sensitive_surface(target)

        self.assertTrue(res.success)
        self.assertIn("Exposed .git Directory", res.evidence)

    # =========================================================================
    # 7. ORIGIN SIBLING HOST CANDIDATE ROUTING
    # =========================================================================

    def test_origin_candidate_resolution(self):
        """Verify detection of unproxied sibling origins responding to Host header routing."""
        target = "https://admin.target.corp:8443"

        def mock_request(method, url, headers=None, **kwargs):
            if "origin.target.corp" in url and headers and headers.get("Host") == "admin.target.corp":
                return make_mock_response(200, "<h1>Direct Origin Access Granted</h1>")
            return make_mock_response(502, "Bad Gateway")

        self.executor.session.request = MagicMock(side_effect=mock_request)
        res = self.executor.resolve_origin_candidate(target)

        self.assertTrue(res.success)
        self.assertEqual(res.status_code, 200)
        self.assertIn("origin.target.corp", res.evidence)
        self.assertIn("-H 'Host: admin.target.corp'", res.poc_curl)

    # =========================================================================
    # 8. CLOSED-LOOP PLAN EXECUTION & POC EMERGENCY ALERT
    # =========================================================================

    @patch("common.tg")
    def test_closed_loop_plan_execution_and_poc_alert(self, mock_tg):
        """Verify that execute_tactical_plan writes verified_pocs.jsonl and fires emergency alert."""
        target = "http://admin-qa.target.corp:8080"
        signals = {"url": target, "status_code": 403}

        handoff = AIReconHandoff(
            summary="QA admin portal returning 403",
            key_findings=["Admin portal 403 blocked"],
            confidence_score=0.9,
            roi_estimation=8.0,
            final_priority_score=7.5,
            iteration_count=0,
            trigger_flags=[],
            suggested_next_actions="Bypass 403",
            allocation_strategy=AllocationStrategy.EXPLOITATION
        )

        def mock_request(method, url, headers=None, **kwargs):
            if headers and headers.get("X-Rewrite-URL") == "/":
                return make_mock_response(200, "<html><title>QA Admin Dashboard</title>Welcome</html>")
            if "/actuator/health" in url:
                return make_mock_response(200, '{"status":"UP"}')
            return make_mock_response(403, "Access Denied")

        self.executor.session.request = MagicMock(side_effect=mock_request)

        results = self.executor.execute_tactical_plan(
            target_url=target,
            signals=signals,
            handoff=handoff,
            program_handle="target_corp",
            output_dir=self.test_dir
        )

        self.assertTrue(any(r.success for r in results))

        # Check key findings escalated with [TACTICALLY VERIFIED]
        self.assertTrue(any("[TACTICALLY VERIFIED]" in f for f in handoff.key_findings))
        # Priority boosted
        self.assertGreaterEqual(handoff.final_priority_score, 9.0)

        # Check persistent PoC file created
        poc_file = self.test_dir / "verified_pocs.jsonl"
        self.assertTrue(poc_file.exists())
        lines = poc_file.read_text(encoding="utf-8").strip().splitlines()
        self.assertGreaterEqual(len(lines), 1)
        poc_data = json.loads(lines[0])
        self.assertIn("curl_command", poc_data)
        self.assertIn("target_url", poc_data)

        # Check emergency Telegram alert dispatched
        self.assertTrue(mock_tg.called)
        alert_msg = mock_tg.call_args[0][0]
        self.assertIn("[VERIFIED POC]", alert_msg)
        self.assertIn("Reproduction PoC", alert_msg)

    # =========================================================================
    # 9. END-TO-END ORCHESTRATOR INTEGRATION
    # =========================================================================

    @patch("common.tg")
    def test_orchestrator_integrates_tactical_executor(self, mock_tg):
        """Verify RecursiveOrchestrator automatically invokes TacticalExecutor on 403 targets."""
        target = "http://internal-api.target.corp:8080/v1"
        signal = {"url": target, "status_code": 403, "title": "403 Forbidden"}

        mock_client = MagicMock()
        mock_client.analyze_asset.return_value = AIReconHandoff(
            summary="High priority internal API with 403 barrier",
            key_findings=["Internal API 403 wall"],
            confidence_score=0.95,
            roi_estimation=8.5,
            final_priority_score=7.8,
            iteration_count=0,
            trigger_flags=[],
            suggested_next_actions="Bypass perimeter",
            allocation_strategy=AllocationStrategy.EXPLOITATION
        )

        def mock_request(method, url, headers=None, **kwargs):
            if headers and headers.get("X-Original-URL") == "/":
                return make_mock_response(200, "{\"api_version\": \"v1\", \"status\": \"online\"}")
            return make_mock_response(403, "Forbidden")

        self.executor.session.request = MagicMock(side_effect=mock_request)

        orch = RecursiveOrchestrator(
            program_handle="e2e_tactical_prog",
            output_dir=self.test_dir,
            max_iterations=1,
            cognitive_client=mock_client,
            tool_adapters=ToolAdapters(),
            memory_store=self.memory,
            tactical_executor=self.executor
        )

        res = orch.process_signal(signal)
        self.assertIsNotNone(res)

        # Tactical findings must be incorporated into handoff
        self.assertTrue(any("[TACTICALLY VERIFIED]" in kf for kf in res.key_findings))

        # Memory store must contain the knowledge
        mem_results = self.memory.search_intel("internal")
        self.assertGreaterEqual(len(mem_results), 1)


if __name__ == "__main__":
    unittest.main()
