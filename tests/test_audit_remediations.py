"""
Regression Tests for Operational & Code Remediations:
- deepdive.module_asn handling dict entries in ip_ranges
- rank_targets reading cognitive_handoffs.jsonl
- TacticalExecutor rejecting HTML/SPA catch-alls, OPTIONS/HEAD FPs, and ccTLD mis-splits
- parse_targets.parse_h1_program skipping out-of-scope assets, supporting Paid + VDP, and handling ccTLDs
- recon_program preserving previous subs/signals on transient empty discovery
- diff_monitor routing through notify.tg Gatekeeper and masking tokens
- KeyPool skipping exhausted (HTTP 402) keys cleanly
- h1_client defaulting OUT to data/h1_programs.json
"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import deepdive.deepdive as deepdive
import pipeline.diff_monitor as diff_monitor
import pipeline.parse_targets as parse_targets
import pipeline.rank_targets as rank_targets
import pipeline.recon as recon
import sources.h1_client as h1_client
from ai.cognitive_client import CognitiveClient, KeyPool
from ai.schemas import TargetAssetContext
from ai.tactical_executor import TacticalExecutor


def _resp(status_code=200, text="", headers=None):
    m = MagicMock()
    m.status_code = status_code
    m.text = text
    m.content = text.encode("utf-8")
    m.headers = headers or {}
    return m


class TestAuditRemediations(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="archrecon_remed_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_module_asn_handles_dict_ip_ranges(self):
        progs = {
            "prog1": {
                "handle": "prog1",
                "root_domains": ["example.com"],
                "ip_ranges": [
                    {"endpoint": "169.254.169.254", "tier": "Tier 2"},
                    {"endpoint": "10.0.0.0/24", "tier": "Tier 2"},
                    {"endpoint": "93.184.216.34, 93.184.216.35", "tier": "Tier 1"},
                    {"endpoint": "93.184.217.0/24", "tier": "Out Of Scope"},
                ],
            }
        }
        state = {}
        with patch.object(deepdive, "DD", self.tmp), \
             patch.object(deepdive, "find_tool", return_value="missing_tool"), \
             patch("subprocess.run", side_effect=FileNotFoundError("no naabu")):
            deepdive.module_asn(progs, state)
        self.assertIn("asn:prog1", state)
        self.assertEqual(state["asn:prog1"]["ips"], 2)

    def test_parse_h1_program_skips_out_of_scope_and_supports_paid_vdp(self):
        raw_paid = {
            "handle": "scopetest",
            "name": "Scope Test",
            "offers_bounties": True,
            "state": "soft_launched",
            "gold_standard_safe_harbor": True,
            "policy": "Up to $5,000 for criticals. Automated scanning is allowed.",
            "structured_scopes": [
                {"asset_identifier": "*.inscope.example.com", "asset_type": "WILDCARD", "eligible_for_submission": True, "eligible_for_bounty": True},
                {"asset_identifier": "https://portal.sub.ukcorp.co.uk", "asset_type": "URL", "eligible_for_submission": True, "eligible_for_bounty": False},
                {"asset_identifier": "*.outofscope.example.com", "asset_type": "WILDCARD", "eligible_for_submission": False, "eligible_for_bounty": False},
                {"asset_identifier": "198.51.100.0/24", "asset_type": "CIDR", "eligible_for_submission": True, "eligible_for_bounty": True},
            ],
        }
        raw_vdp = {
            "handle": "vdptest",
            "name": "VDP Test",
            "offers_bounties": False,
            "state": "public_mode",
            "policy": "Do not use automated scanners.",
            "structured_scopes": [
                {"asset_identifier": "app.vdp.org", "asset_type": "URL", "eligible_for_submission": True, "eligible_for_bounty": False},
            ],
        }
        parsed_paid = parse_targets.parse_h1_program(raw_paid)
        self.assertEqual(parsed_paid["root_domains"], ["inscope.example.com", "portal.sub.ukcorp.co.uk"])
        self.assertNotIn("outofscope.example.com", parsed_paid["root_domains"])
        self.assertEqual(len(parsed_paid["ip_ranges"]), 1)
        self.assertEqual(parsed_paid["recon_mode"], "full")
        self.assertTrue(parsed_paid["offers_bounties"])
        self.assertEqual(parsed_paid["max_bounty"], 5000)

        parsed_vdp = parse_targets.parse_h1_program(raw_vdp)
        self.assertEqual(parsed_vdp["root_domains"], ["app.vdp.org"])
        self.assertFalse(parsed_vdp["offers_bounties"])
        self.assertEqual(parsed_vdp["automation_policy"], "forbidden")
        self.assertEqual(parsed_vdp["recon_mode"], "passive")
        self.assertGreater(parsed_paid["priority"], parsed_vdp["priority"])

    def test_rank_targets_reads_cognitive_handoffs(self):
        recon_dir = self.tmp / "recon" / "demo"
        recon_dir.mkdir(parents=True)
        out_dir = self.tmp / "out"
        out_dir.mkdir(parents=True)
        (recon_dir / "signals.jsonl").write_text(
            json.dumps({"url": "https://api.demo.com", "status_code": 200, "program": "demo"}) + "\n",
            encoding="utf-8",
        )
        (recon_dir / "cognitive_handoffs.jsonl").write_text(
            json.dumps({
                "target": "https://api.demo.com",
                "priority": 8.5,
                "strategy": "EXPLOITATION",
                "confidence": 0.9,
                "summary": "Exposed API",
                "key_findings": ["Open API"],
            }) + "\n",
            encoding="utf-8",
        )
        with patch.object(rank_targets, "RECON", recon_dir.parent), \
             patch.object(rank_targets, "OUT", out_dir), \
             patch.object(sys, "argv", ["rank_targets.py", "--no-llm"]):
            rank_targets.main()
        potential = json.loads((out_dir / "potential.jsonl").read_text(encoding="utf-8").splitlines()[0])
        self.assertGreater(potential["ai_boost"], 0)
        self.assertEqual(potential["ai_strategy"], "EXPLOITATION")

    def test_tactical_executor_rejects_spa_html_and_options_and_uses_cctld(self):
        ex = TacticalExecutor(rate_limit_delay=0.0)

        # 1. Reject SPA HTML catch-all on /actuator and ignore security.txt
        def mock_spa(method, url, headers=None, **kwargs):
            if url.endswith("/.well-known/security.txt"):
                return _resp(200, "Contact: mailto:sec@example.com", {"Content-Type": "text/plain"})
            if url.endswith("/actuator"):
                return _resp(200, "<!doctype html><html><body>actuator bundle</body></html>", {"Content-Type": "text/html"})
            return _resp(404, "Not Found")

        ex.session.request = MagicMock(side_effect=mock_spa)
        res_probe = ex.probe_sensitive_surface("https://app.example.com")
        self.assertFalse(res_probe.success)

        # 2. Reject OPTIONS/HEAD false bypasses on 403
        def mock_403_options(method, url, headers=None, **kwargs):
            if method in ("OPTIONS", "HEAD"):
                return _resp(200, "Allow: GET, POST, OPTIONS")
            return _resp(403, "Forbidden")

        ex.session.request = MagicMock(side_effect=mock_403_options)
        res_403 = ex.execute_403_bypass("https://blocked.example.com/admin")
        self.assertFalse(res_403.success)

        # 3. Origin candidate uses ccTLD root domain (brand22.com.au, not com.au)
        seen_urls = []

        def mock_origin(method, url, headers=None, **kwargs):
            seen_urls.append(url)
            return _resp(404, "Not Found")

        ex.session.request = MagicMock(side_effect=mock_origin)
        ex.resolve_origin_candidate("https://api.brand22.com.au")
        self.assertTrue(all("brand22.com.au" in u for u in seen_urls))
        self.assertFalse(any("://origin.com.au" in u or "://direct.com.au" in u for u in seen_urls))

    def test_extract_host_strips_wildcard_and_rejects_raw_ip(self):
        self.assertEqual(parse_targets.extract_host("https://*.hex.example.com"), "hex.example.com")
        self.assertEqual(parse_targets.extract_host("portal.sub.ukcorp.co.uk/app"), "portal.sub.ukcorp.co.uk")
        self.assertIsNone(parse_targets.extract_host("192.0.2.1"))

    def test_recon_program_preserves_previous_data_on_empty_outage(self):
        prog_dir = self.tmp / "recon" / "testprog"
        prog_dir.mkdir(parents=True)
        (prog_dir / "subs.txt").write_text("api.example.com\n", encoding="utf-8")
        prev_sig = json.dumps({"url": "https://api.example.com", "status_code": 200}) + "\n"
        (prog_dir / "signals.jsonl").write_text(prev_sig, encoding="utf-8")

        prog = {
            "handle": "testprog",
            "recon_mode": "probe",
            "automation_policy": "unknown",
            "max_bounty": 1000,
            "root_domains": ["example.com"],
        }
        with patch.object(recon, "RECON", self.tmp / "recon"), \
             patch.object(recon, "run_subdomain_discovery", return_value=set()), \
             patch.object(recon, "probe", return_value=[]):
            recon.recon_program(prog)

        self.assertEqual((prog_dir / "subs.txt").read_text(encoding="utf-8").strip(), "api.example.com")
        self.assertEqual((prog_dir / "signals.jsonl").read_text(encoding="utf-8"), prev_sig)

    def test_diff_monitor_uses_gatekeeper_and_suppresses_noise(self):
        with patch("notify.tg.send_telegram_payload") as mock_send, \
             patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "123:SECRET_TOKEN", "TELEGRAM_CHAT_ID": "999"}):
            ok = diff_monitor.send_telegram("🔎 <b>ArchRecon Diff</b> — 5 change(s)")
            self.assertTrue(ok)
            mock_send.assert_not_called()

    def test_keypool_skips_exhausted_keys(self):
        keys_file = self.tmp / "keys.txt"
        keys_file.write_text("sk_test_key_one_111111111111\nsk_test_key_two_222222222222\n", encoding="utf-8")
        pool = KeyPool(keys_file=str(keys_file))
        client = CognitiveClient()
        client.key_pool = pool

        ctx = TargetAssetContext(target_url="https://api.example.com", status_code=200)
        with patch.object(client, "_stream_completion", side_effect=RuntimeError("HTTP 402: insufficient_quota")) as mock_call, \
             patch("ai.cognitive_client.alert_inference_outage"):
            with self.assertRaises(RuntimeError):
                client.analyze_asset(ctx)
        # Should stop after trying each of the 2 keys once (not 2 keys x 2 models = 4)
        self.assertEqual(mock_call.call_count, 2)
        self.assertEqual(pool.active_count(), 0)

    def test_h1_client_out_path_points_to_data(self):
        self.assertEqual(h1_client.OUT.parent.name, "data")
        self.assertEqual(h1_client.OUT.name, "h1_programs.json")


if __name__ == "__main__":
    unittest.main(verbosity=2)
