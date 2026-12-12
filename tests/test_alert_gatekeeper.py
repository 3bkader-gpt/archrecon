"""
Unit and Integration Tests for ArchRecon Alert Gatekeeper and Noise Suppression.
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from notify.tg import (
    check_dedup_and_rate_limit,
    evaluate_alert_gatekeeper,
    normalize_message_signature,
    record_alert_sent,
)


class TestAlertGatekeeper(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="archrecon_tg_test_"))
        self.cache_file = self.tmp_dir / "sent_alerts_cache.json"
        self.config = {
            "mode": "critical_only",
            "min_confidence": 0.80,
            "dedup_hours": 24,
            "suppress_recon_noise": True,
            "allow_progress_updates": True,
            "progress_frequency": 15,
            "max_alerts_per_hour": 15,
        }

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # 1. NOISE FILTERING TESTS
    def test_gatekeeper_allows_progress_updates_when_enabled(self):
        """Spaced out progress updates (every 15 programs) are allowed when enabled."""
        msg = "⚙️ progress: <b>15 / 100</b> programs processed — report refreshed"
        allowed, reason = evaluate_alert_gatekeeper(msg, self.config)
        self.assertTrue(allowed)
        self.assertEqual(reason, "progress_update_allowed")

    def test_gatekeeper_rejects_progress_spam_when_disabled(self):
        """Routine progress ticks must be dropped when allow_progress_updates is disabled."""
        cfg = dict(self.config)
        cfg["allow_progress_updates"] = False
        msg = "⚙️ progress: <b>15 / 100</b> programs processed — report refreshed"
        allowed, reason = evaluate_alert_gatekeeper(msg, cfg)
        self.assertFalse(allowed)
        self.assertIn("noise_pattern_detected", reason)

    def test_gatekeeper_rejects_sourcemap_alerts(self):
        """Frontend source map discoveries are non-critical recon artifacts and must be dropped."""
        msg = "🗺️ <b>Source map exposed!</b> [target_corp]\n<code>app.target.corp</code> — 5 map file(s)"
        allowed, reason = evaluate_alert_gatekeeper(msg, self.config)
        self.assertFalse(allowed)
        self.assertIn("noise_pattern_detected", reason)

    def test_gatekeeper_rejects_reflected_param_alerts(self):
        """Unverified reflected parameter checks are not exploits and must be dropped."""
        msg = "🔓 <b>Sensitive param reflects!</b>\n<code>admin</code> on <code>https://target.corp/login</code>"
        allowed, reason = evaluate_alert_gatekeeper(msg, self.config)
        self.assertFalse(allowed)
        self.assertIn("noise_pattern_detected", reason)

    def test_gatekeeper_rejects_overnight_lifecycle_notices(self):
        """Routine start and completion notifications must be dropped."""
        start_msg = "🌙 <b>Overnight recon started</b>\nqueued: 50 programs"
        done_msg = "✅ <b>Overnight complete</b>\nprocessed: 50 programs"
        self.assertFalse(evaluate_alert_gatekeeper(start_msg, self.config)[0])
        self.assertFalse(evaluate_alert_gatekeeper(done_msg, self.config)[0])

    def test_gatekeeper_rejects_diff_monitor_noise(self):
        """Routine HTTP status or tech diff monitors must be dropped."""
        msg = "🔎 <b>ArchRecon Diff</b> — 15 change(s) @ 2026-10-11T12:00:00Z"
        allowed, reason = evaluate_alert_gatekeeper(msg, self.config)
        self.assertFalse(allowed)
        self.assertIn("noise_pattern_detected", reason)

    def test_gatekeeper_rejects_medium_and_low_agent_verdicts(self):
        """Agent verdicts below HIGH/CRITICAL must be dropped."""
        medium_msg = "⚠️ <b>ArchRecon AGENT — MEDIUM</b>\n🎯 Target: https://target.corp\nConfidence: 50%"
        low_msg = "📌 <b>ArchRecon AGENT — LOW</b>\n🎯 Target: https://target.corp"
        self.assertFalse(evaluate_alert_gatekeeper(medium_msg, self.config)[0])
        self.assertFalse(evaluate_alert_gatekeeper(low_msg, self.config)[0])

    def test_gatekeeper_rejects_discard_strategy_and_low_priority_ai_alerts(self):
        """AI alerts for discarded or low-priority assets (e.g. status pages) must be dropped."""
        samsung_msg = (
            "🚨 <b>ArchRecon AI Alert: High-Value Target Found</b>\n"
            "🎯 <b>Target:</b> <code>https://status-samsung.brand04.example.com:443</code>\n"
            "🏢 <b>Program:</b> <code>@example-program</code>\n"
            "⚡ <b>Priority Score:</b> <code>1.63/10</code>\n"
            "🏷️ <b>Strategy:</b> <code>DISCARD</code>\n"
            "📝 <b>Summary:</b> Low-value third-party status page (Samsung)\n"
        )
        allowed, reason = evaluate_alert_gatekeeper(samsung_msg, self.config)
        self.assertFalse(allowed)
        self.assertIn("noise_pattern_detected", reason)

    # 2. CRITICAL WHITELIST ACCEPTANCE TESTS
    def test_gatekeeper_allows_verified_poc(self):
        """Closed-loop verified exploits with HTTP PoC evidence must pass."""
        msg = (
            "🎯 <b>[VERIFIED POC] Closed-Loop Tactical Exploit Confirmed!</b>\n"
            "🏢 <b>Program:</b> <code>@target_bounty</code>\n"
            "📍 <b>Target:</b> <code>https://admin.target.corp/api/admin</code>\n"
            "⚡ <b>Vuln Type:</b> <code>403_header_bypass</code>\n"
            "📋 <b>Reproduction PoC:</b>\n<code>curl -H 'X-Original-URL: /admin' https://admin.target.corp/</code>"
        )
        allowed, reason = evaluate_alert_gatekeeper(msg, self.config)
        self.assertTrue(allowed)
        self.assertEqual(reason, "critical_finding_verified")

    def test_gatekeeper_allows_critical_agent_alert(self):
        """AI Agent CRITICAL verdict must pass."""
        msg = (
            "💀🚨 <b>ArchRecon AGENT — CRITICAL</b>\n"
            "🎯 <b>Target:</b> <code>https://api.target.corp</code>\n"
            "⚡ <b>Confidence:</b> <code>95%</code>\n"
            "🔴 <b>Vulnerabilities:</b> SQL Injection on /v1/search"
        )
        allowed, reason = evaluate_alert_gatekeeper(msg, self.config)
        self.assertTrue(allowed)
        self.assertEqual(reason, "critical_finding_verified")

    def test_gatekeeper_allows_open_cloud_bucket(self):
        """Confirmed open cloud storage buckets must pass."""
        msg = "🪣 <b>Open cloud bucket!</b> [target_corp]\naws <code>target-corp-backups</code> → <b>PUBLIC-LIST</b>"
        allowed, reason = evaluate_alert_gatekeeper(msg, self.config)
        self.assertTrue(allowed)
        self.assertEqual(reason, "critical_finding_verified")

    def test_gatekeeper_allows_critical_js_secrets(self):
        """High-entropy secrets discovered in JS must pass."""
        msg = "🔑 <b>Secrets in JS</b> [target_corp]\n<code>private_key</code> on <code>target.corp</code>"
        allowed, reason = evaluate_alert_gatekeeper(msg, self.config)
        self.assertTrue(allowed)
        self.assertEqual(reason, "critical_finding_verified")

    def test_gatekeeper_allows_graphql_introspection(self):
        """Open GraphQL introspection schema dumps must pass."""
        msg = "🕸️ <b>GraphQL introspection OPEN!</b>\n<code>https://api.target.corp/graphql</code> — full schema dumped"
        allowed, reason = evaluate_alert_gatekeeper(msg, self.config)
        self.assertTrue(allowed)
        self.assertEqual(reason, "critical_finding_verified")

    # 3. DEDUPLICATION AND RATE LIMITING TESTS
    def test_deduplication_suppresses_repeat_alerts(self):
        """Identical alerts within the 24-hour window must be deduplicated."""
        with patch("notify.tg.CACHE_FILE", self.cache_file), \
             patch("notify.tg.STATE_DIR", self.tmp_dir):

            msg = "🎯 <b>[VERIFIED POC] Closed-Loop Tactical Exploit Confirmed!</b>\nTarget: https://vuln.corp"
            sig = normalize_message_signature(msg)

            # First alert passes
            can_send_1, _ = check_dedup_and_rate_limit(sig, self.config)
            self.assertTrue(can_send_1)
            record_alert_sent(sig, msg)

            # Immediate repeat alert is suppressed
            can_send_2, reason_2 = check_dedup_and_rate_limit(sig, self.config)
            self.assertFalse(can_send_2)
            self.assertIn("duplicate_alert_suppressed", reason_2)

    def test_signature_normalization_ignores_timestamp_fluctuations(self):
        """Slight timestamp changes in the same alert must produce identical signatures."""
        msg1 = "🎯 <b>[VERIFIED POC] Closed-Loop Tactical Exploit Confirmed!</b> @ 2026-10-11T12:00:00Z on https://api.corp"
        msg2 = "🎯 <b>[VERIFIED POC] Closed-Loop Tactical Exploit Confirmed!</b> @ 2026-10-11T12:05:30Z on https://api.corp"
        sig1 = normalize_message_signature(msg1)
        sig2 = normalize_message_signature(msg2)
        self.assertEqual(sig1, sig2)

    def test_hourly_rate_limit_throttling(self):
        """Burst of more than max_alerts_per_hour must be throttled."""
        with patch("notify.tg.CACHE_FILE", self.cache_file), \
             patch("notify.tg.STATE_DIR", self.tmp_dir):

            cfg = dict(self.config)
            cfg["max_alerts_per_hour"] = 3

            # Record 3 distinct alerts
            for i in range(3):
                sig = f"distinct_sig_{i}"
                can_send, _ = check_dedup_and_rate_limit(sig, cfg)
                self.assertTrue(can_send)
                record_alert_sent(sig, f"Alert {i}")

            # 4th distinct alert within the same hour exceeds limit
            sig4 = "distinct_sig_4"
            can_send_4, reason_4 = check_dedup_and_rate_limit(sig4, cfg)
            self.assertFalse(can_send_4)
            self.assertIn("hourly_rate_limit_exceeded", reason_4)

    def test_force_flag_bypasses_filters(self):
        """Using --force must allow any message."""
        msg = "⚙️ progress: <b>5 / 50</b> programs processed"
        allowed, reason = evaluate_alert_gatekeeper(msg, self.config, force=True)
        self.assertTrue(allowed)
        self.assertEqual(reason, "forced_override")


if __name__ == "__main__":
    unittest.main(verbosity=2)
