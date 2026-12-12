"""
Phase 13 Stage 3 Historical & Neglected API Discovery Test Suite:
  1. Postman v2.1 nested collection parsing + auth header redaction + scope check + MemoryStore ingest.
  2. Versioned mobile APK v1 endpoint diffing + RoE-gated liveness probe.
  3. Staging-to-production source map correlation in MemoryStore & analyze_javascript integration.
"""

import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ai.agent_tools import analyze_javascript
from ai.memory_store import MemoryStore
from deepdive.mobile_analyzer import analyze_program_mobile_apps, diff_mobile_versions, probe_legacy_endpoints
from deepdive.postman_hunter import hunt_postman_workspaces, parse_postman_collection
from deepdive.sourcemap_xref import (
    correlate_bundle_with_sourcemaps,
    index_parsed_sourcemap,
    normalize_bundle_name,
)


class TestPhase13PostmanSourcemapMobile(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # 1. Postman v2.1 Collection Parsing + Redaction + Scope + MemoryStore
    # ------------------------------------------------------------------
    def test_postman_collection_parsing_redaction_and_scope(self):
        prog = {
            "handle": "acme",
            "wildcards": [{"endpoint": "*.acme.com"}],
            "root_domains": ["acme.com"],
            "out_of_scope": ["billing-oos.acme.com"],
        }
        col_json = {
            "info": {"name": "Acme Partner Internal API"},
            "variable": [{"key": "baseUrl", "value": "https://partner-api.acme.com"}],
            "item": [
                {
                    "name": "Orders",
                    "item": [
                        {
                            "name": "Create Order",
                            "request": {
                                "method": "POST",
                                "header": [
                                    {"key": "Authorization", "value": "Bearer super_secret_token_99999"},
                                    {"key": "X-Tenant-Id", "value": "tenant-42"},
                                ],
                                "url": {
                                    "raw": "{{baseUrl}}/api/v2/orders?include=items",
                                    "query": [{"key": "include", "value": "items"}],
                                },
                                "body": {
                                    "mode": "raw",
                                    "raw": '{"item_id": 123, "quantity": 1, "api_secret": "sk_live_secret999"}',
                                },
                            },
                        },
                        {
                            "name": "OOS Billing Hook",
                            "request": {
                                "method": "POST",
                                "url": "https://billing-oos.acme.com/charge",
                            },
                        },
                        {
                            "name": "Third-party Analytics",
                            "request": {
                                "method": "GET",
                                "url": "https://evil-unrelated.example/ping",
                            },
                        },
                    ],
                }
            ],
        }

        parsed = parse_postman_collection(col_json, prog=prog)
        self.assertEqual(parsed["endpoints_count"], 1)
        ep = parsed["endpoints"][0]
        self.assertEqual(ep["method"], "POST")
        self.assertEqual(ep["path"], "/api/v2/orders")
        self.assertEqual(ep["headers"]["Authorization"], "<REDACTED>")
        self.assertEqual(ep["headers"]["X-Tenant-Id"], "tenant-42")
        self.assertIn("include", ep["query_params"])
        self.assertIn("quantity", ep["body_keys"])

        db_path = self.tmp / "mem.db"
        out_file = self.tmp / "postman_findings.jsonl"
        with patch("deepdive.postman_hunter.search_postman_public_api", return_value=[{"id": "col-1", "name": "Acme"}]), \
             patch("deepdive.postman_hunter.fetch_postman_collection_json", return_value=col_json):
            res = hunt_postman_workspaces("acme.com", prog=prog, out_file=out_file, memory_db_path=db_path)

        self.assertEqual(res["endpoints_count"], 1)
        self.assertTrue(out_file.exists())
        written = out_file.read_text(encoding="utf-8")
        self.assertNotIn("super_secret_token_99999", written)

        ctx = MemoryStore(db_path=db_path).retrieve_context_for_target("https://partner-api.acme.com", "acme.com")
        self.assertIn("POST /api/v2/orders", ctx["known_endpoints"])

    # ------------------------------------------------------------------
    # 2. Old Mobile Releases Archaeology (v1 Diff + RoE-Gated Liveness)
    # ------------------------------------------------------------------
    def test_mobile_version_archaeology_v1_diff_and_gated_probe(self):
        prog_probe = {
            "handle": "acme",
            "automation_policy": "unknown",
            "recon_mode": "probe",
            "rate_limit_rps": 5.0,
            "wildcards": [{"endpoint": "*.acme.com"}],
            "root_domains": ["acme.com"],
        }
        prog_forb = {
            "handle": "acmelock",
            "automation_policy": "forbidden",
            "recon_mode": "passive",
            "wildcards": [{"endpoint": "*.acme.com"}],
            "root_domains": ["acme.com"],
        }

        apps_dir = self.tmp / "apps"
        (apps_dir / "acme").mkdir(parents=True)

        for ver, eps in (
            ("1.0.0", b"https://api.acme.com/api/v1/legacy-transfer\x00https://api.acme.com/api/v2/status\x00"),
            ("2.0.0", b"https://api.acme.com/api/v2/status\x00"),
        ):
            p = apps_dir / "acme" / f"app-{ver}.apk"
            manifest = f'<manifest package="com.acme" versionName="{ver}"><application/></manifest>'.encode("utf-8")
            with zipfile.ZipFile(p, "w") as zf:
                zf.writestr("AndroidManifest.xml", manifest)
                zf.writestr("classes.dex", b"dex\n035\x00" + eps)

        with patch("deepdive.mobile_analyzer.RECON", self.tmp / "recon"), \
             patch.dict(os.environ, {"ARCHRECON_DISABLE_APKEEP": "1"}), \
             patch("deepdive.mobile_analyzer.requests.get", return_value=MagicMock(status_code=200, headers={"Content-Type": "application/json"})) as mock_get:
            summary = analyze_program_mobile_apps(
                prog_probe,
                include_old_versions=True,
                probe_legacy=True,
                apps_dir=apps_dir,
                versions_dir=self.tmp / "versions",
                findings_out=self.tmp / "mobile.jsonl",
            )
            self.assertEqual(summary["versions_analyzed"], 2)
            self.assertTrue(any("/api/v1/legacy-transfer" in ep for ep in summary["deprecated_legacy_endpoints"]))
            self.assertTrue(any(item["status_code"] == 200 for item in summary["live_legacy_endpoints"]))
            mock_get.assert_called()

        # Forbidden program must NEVER probe legacy endpoints over HTTP
        with patch("deepdive.mobile_analyzer.requests.get") as mock_forb:
            res_forb = probe_legacy_endpoints(["https://api.acme.com/api/v1/legacy-transfer"], prog=prog_forb)
            self.assertEqual(res_forb, [])
            mock_forb.assert_not_called()

    # ------------------------------------------------------------------
    # 3. Staging-to-Prod Source Map Cross-Referencing
    # ------------------------------------------------------------------
    def test_staging_to_prod_sourcemap_cross_referencing(self):
        self.assertEqual(normalize_bundle_name("https://cdn.acme.com/app.8f1a2b3c4d.js?v=1"), "app.js")
        db_path = self.tmp / "smap.db"

        index_parsed_sourcemap(
            js_url="https://staging.acme.com/static/app.1111aaaa.js",
            map_url="https://staging.acme.com/static/app.1111aaaa.js.map",
            sources=["webpack:///src/admin/ImpersonatePanel.tsx"],
            endpoints=["/api/v2/admin/impersonate", "/api/v2/internal/audit-log"],
            program_handle="acme",
            db_path=db_path,
        )

        # Production bundle uses a different build hash (`9999bbbb`) and has no .map
        xref = correlate_bundle_with_sourcemaps(
            "https://app.acme.com/static/app.9999bbbb.js",
            db_path=db_path,
        )
        self.assertEqual(xref["status"], "ok")
        self.assertIn("/api/v2/admin/impersonate", xref["correlated_sourcemap_endpoints"])
        self.assertIn("/api/v2/internal/audit-log", xref["correlated_sourcemap_endpoints"])

        # Verify analyze_javascript seamlessly surfaces correlated staging endpoints
        fake_js = MagicMock(status_code=200, text="console.log('minified production bundle');")
        with patch("ai.agent_tools._enforce_tool_policy", return_value=(True, {}, 0)), \
             patch("ai.agent_tools.requests.get", return_value=fake_js), \
             patch("deepdive.sourcemap_xref.correlate_bundle_with_sourcemaps", return_value=xref):
            aj = analyze_javascript("https://app.acme.com/static/app.9999bbbb.js", program_handle="acme")
            self.assertEqual(aj["status"], "ok")
            self.assertIn("/api/v2/admin/impersonate", aj["correlated_sourcemap_endpoints"])


if __name__ == "__main__":
    unittest.main()
