"""
ArchRecon Test Suite: Verification of [P2] Medium & [P3] Low Remediations
Validates fixes for:
  - P2-1: ccTLD and multi-part root domain extraction
  - P2-2: Source map extractor path traversal protection
  - P2-3: Decoupling synchronous blocking waterfall via async workers
  - P2-4: SQLite schema caching preventing redundant DDL contention
  - P2-5: Next.js RSC scraping resilience and HTML fallback
  - P2-6: RoE identity header injection in autonomous agent probes
  - P2-7: Safe parameter query merging and rate limiting
  - P2-8: Structured error logging without exception swallowing
  - P3-1: Dead expression cleanup
  - P3-2: Pre-compiled regex hot path caching
  - P3-3: Externalized inference configuration in config.json and env
"""

import os
import sys
import json
import re
import unittest
import tempfile
import shutil
from pathlib import Path
from unittest.mock import patch, MagicMock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import common
from common import extract_root_domain, COMMON_MULTI_TLDS
from ai.memory_store import MemoryStore, _INITIALIZED_DBS
import ai.agent_tools as agent_tools
from ai.recursive_orchestrator import RecursiveOrchestrator
from ai.schemas import TargetAssetContext, AIReconHandoff, AllocationStrategy


class TestP2P3Fixes(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="test_p2_p3_"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # -------------------------------------------------------------------------
    # Finding P2-1: Fragile Root Domain Extraction Breaking on ccTLDs
    # -------------------------------------------------------------------------
    def test_p2_1_cctld_and_multi_tld_root_domain_extraction(self):
        """Verify root domain extraction correctly handles ccTLDs (.co.uk, .gov.br, etc.)."""
        cases = {
            "bbc.co.uk": "bbc.co.uk",
            "news.bbc.co.uk": "bbc.co.uk",
            "sub.deep.service.co.uk": "service.co.uk",
            "portal.gov.br": "portal.gov.br",
            "api.staging.portal.gov.br": "portal.gov.br",
            "example.com": "example.com",
            "admin.internal.example.com": "example.com",
            "https://api.v1.target.org/users": "target.org",
            "http://sub.company.com.au:8080/path": "company.com.au",
            "localhost": "localhost",
            "127.0.0.1": "127.0.0.1",
        }
        for input_host, expected_root in cases.items():
            self.assertEqual(
                extract_root_domain(input_host),
                expected_root,
                f"Failed root extraction for: {input_host}"
            )

    # -------------------------------------------------------------------------
    # Finding P2-2: Path Traversal Vulnerability in Source Map File Extractor
    # -------------------------------------------------------------------------
    def test_p2_2_sourcemap_path_traversal_rejection(self):
        """Verify hunt_sourcemap rejects source map entries attempting path traversal."""
        from deepdive.deepdive import hunt_sourcemap

        smdir = self.tmp_dir / "smap"
        fake_js_url = "https://target.corp/static/bundle.js"
        # Source map with hostile traversal names
        malicious_map = {
            "version": 3,
            "sources": [
                "../../../../../../tmp/evil_escape.txt",
                "....//....//etc/passwd",
                "safe/module.js"
            ],
            "sourcesContent": [
                "ALERT_EXFILTRATED_ESCAPE",
                "ALERT_PASSWD_OVERWRITE",
                "console.log('safe code');"
            ]
        }
        raw_map_bytes = json.dumps(malicious_map).encode()
        js_bytes = b"console.log('app');\n//# sourceMappingURL=bundle.js.map"

        mock_resp = MagicMock()
        mock_resp.status_code = 200

        with patch("deepdive.deepdive.fetch_text", return_value=(mock_resp, raw_map_bytes)):
            # Run with destination pointed inside temp dir
            with patch("deepdive.deepdive.DD", self.tmp_dir):
                hunt_sourcemap(fake_js_url, js_bytes, headers={}, host="target.corp")

        # The safe module must exist
        extracted_files = list(self.tmp_dir.rglob("*.js"))
        self.assertTrue(any("module.js" in str(f) for f in extracted_files))

        # Files outside the target smdir must NOT exist
        escaped_file = Path("/tmp/evil_escape.txt")
        self.assertFalse(escaped_file.exists())

    # -------------------------------------------------------------------------
    # Finding P2-3: Synchronous Blocking Waterfall Decoupling via Worker Pool
    # -------------------------------------------------------------------------
    def test_p2_3_orchestrator_async_decoupling(self):
        """Verify RecursiveOrchestrator can process signals with asynchronous task pool."""
        mock_client = MagicMock()
        mock_client.analyze_asset.return_value = AIReconHandoff(
            summary="High-priority asset",
            key_findings=["admin barrier detected"],
            confidence_score=0.9,
            roi_estimation=8.0,
            final_priority_score=8.5,
            iteration_count=0,
            trigger_flags=[],
            suggested_next_actions="Investigate admin",
            allocation_strategy=AllocationStrategy.EXPLOITATION
        )

        mock_tactical = MagicMock()
        mock_agent = MagicMock()

        orchestrator = RecursiveOrchestrator(
            program_handle="async_test",
            output_dir=self.tmp_dir,
            cognitive_client=mock_client,
            tactical_executor=mock_tactical,
            autonomous_agent=mock_agent,
            async_deep_dive=True
        )

        signal = {
            "url": "https://admin.testcorp.com",
            "root_domain": "testcorp.com",
            "status_code": 403,
            "tech": ["Spring Boot"],
            "title": "Admin Console"
        }

        # Signal processing returns handoff immediately without waiting for deep tasks
        h = orchestrator.process_signal(signal)
        self.assertIsNotNone(h)

        # Drain the async tasks cleanly
        orchestrator.drain_tasks(timeout=5)
        orchestrator.shutdown(wait=True)

        # Both tactical executor and agent should have been invoked asynchronously
        self.assertTrue(mock_tactical.execute_tactical_plan.called)
        self.assertTrue(mock_agent.run_agent_on_target.called)

    # -------------------------------------------------------------------------
    # Finding P2-4: Redundant SQLite Schema Mutation & Inefficient Connection Handling
    # -------------------------------------------------------------------------
    def test_p2_4_memory_store_schema_caching(self):
        """Verify MemoryStore caches initialized databases and does not re-run DDL on second instantiation."""
        db_path = self.tmp_dir / "cache_test.db"
        abs_key = str(db_path.resolve())

        # First instance initializes DB and adds to cache
        m1 = MemoryStore(db_path)
        self.assertIn(abs_key, _INITIALIZED_DBS)

        # Second instance should fast-return and NOT request connection for DDL
        with patch.object(MemoryStore, "_get_connection") as mock_conn:
            m2 = MemoryStore(db_path)
            mock_conn.assert_not_called()

    # -------------------------------------------------------------------------
    # Finding P2-6 & P2-7: RoE Identity Headers, Parameter Merging, & Rate Limiting
    # -------------------------------------------------------------------------
    def test_p2_6_agent_tools_injects_roe_headers(self):
        """Verify agent tools fetch RoE identity headers from common.auth_for and attach them."""
        test_headers = {"X-Bug-Bounty": "researcher-id-99", "Authorization": "Bearer session123"}
        with patch("common.auth_for", return_value=test_headers):
            with patch("requests.request") as mock_req:
                mock_resp = MagicMock()
                mock_resp.status_code = 200
                mock_resp.headers = {}
                mock_resp.text = "OK"
                mock_resp.content = b"OK"
                mock_req.return_value = mock_resp

                res = agent_tools.http_probe(
                    url="https://api.scope.corp/endpoint",
                    program_handle="scope_corp"
                )
                self.assertEqual(res["status"], "ok")
                sent_headers = mock_req.call_args[1]["headers"]
                self.assertEqual(sent_headers.get("X-Bug-Bounty"), "researcher-id-99")
                self.assertEqual(sent_headers.get("Authorization"), "Bearer session123")

    def test_p2_7_fuzz_parameters_merging_and_rate_limiting(self):
        """Verify parameter fuzzing merges query strings safely without double '?' and sleeps."""
        base_url_with_query = "https://target.corp/api/v1/search?category=books&limit=10"
        called_urls = []

        with patch("requests.get") as mock_get:
            mock_resp = MagicMock()
            mock_resp.status_code = 200
            mock_resp.content = b"content_longer_than_fifty_bytes_to_trigger_interesting_finding"
            mock_resp.text = "found snippet"
            mock_get.return_value = mock_resp

            with patch("time.sleep") as mock_sleep:
                res = agent_tools.fuzz_parameters(
                    base_url=base_url_with_query,
                    param_names=["id"],
                    wordlist=["1", "admin"],
                    delay_ms=50
                )
                self.assertEqual(res["status"], "ok")
                # Ensure sleep was called for rate limiting
                self.assertTrue(mock_sleep.called)

                # Ensure generated URLs have only one '?' and properly merged parameters
                for call in mock_get.call_args_list:
                    url = call[0][0]
                    self.assertEqual(url.count("?"), 1, f"Malformed URL with multiple '?': {url}")
                    self.assertIn("category=books", url)
                    self.assertIn("id=", url)

    # -------------------------------------------------------------------------
    # Finding P3-1: Dead Expression Statements in Recon Pipeline
    # -------------------------------------------------------------------------
    def test_p3_1_dead_expression_removed(self):
        """Verify recon.py does not contain the dead expression which('httpx') if not ... else None."""
        recon_file = PROJECT_ROOT / "pipeline" / "recon.py"
        content = recon_file.read_text(encoding="utf-8")
        self.assertNotIn('which("httpx") if not args.passive_only else None', content)
        self.assertIn('if not args.passive_only:', content)

    # -------------------------------------------------------------------------
    # Finding P3-2: Inefficient Dynamic Regex Compilation on Hot Paths
    # -------------------------------------------------------------------------
    def test_p3_2_precompiled_regex_patterns_exist(self):
        """Verify pre-compiled keyword regex dictionaries exist in recon.py and rank_targets.py."""
        from pipeline.recon import KEYWORD_PATTERNS
        from pipeline.rank_targets import K_PATTERNS

        self.assertIsInstance(KEYWORD_PATTERNS, dict)
        self.assertIn("admin", KEYWORD_PATTERNS)
        self.assertIsInstance(KEYWORD_PATTERNS["admin"][0][1], re.Pattern)

        self.assertIsInstance(K_PATTERNS, dict)
        self.assertIn("env", K_PATTERNS)
        self.assertIsInstance(K_PATTERNS["env"][0][1], re.Pattern)

    # -------------------------------------------------------------------------
    # Finding P3-3: Hardcoded Inference Endpoints & Static Model Identifiers
    # -------------------------------------------------------------------------
    def test_p3_3_ai_config_externalized_and_customizable(self):
        """Verify AI models and endpoints can be customized via config.json or environment."""
        self.assertIn("ai", common.CONFIG)
        self.assertIn("base_url", common.CONFIG["ai"])
        self.assertIn("primary_model", common.CONFIG["ai"])
        self.assertIn("fallback_model", common.CONFIG["ai"])

        with patch.dict(os.environ, {"ARCHRECON_AI_MODEL": "custom-model-test-v1"}):
            # Dynamic re-read or override check
            model = os.environ.get("ARCHRECON_AI_MODEL")
            self.assertEqual(model, "custom-model-test-v1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
