"""
Phase 12 Stage 2 Invisible Surface Recon & Cross-Program Fingerprinting Test Suite:
  1. Pure-Python mmh3_32 & Shodan favicon hash verification + MemoryStore cross-program correlation
     + Credit-Protected Shodan adapter (SHODAN_AUTO_QUERY=0 guard).
  2. Pure-Python synthetic `.apk` ZIP + XML/AXML + classes.dex parsing & `.ipa` plist parsing
     + exported components, deep links, internal API URLs, secret redaction & mobile_hosts.txt export.
  3. CSP / Security Header domain mining (filtered out noisy CDNs, scoped to program).
  4. IaC Docker Hub + GitHub Code Search parser & SecretSieve redaction + scope verification.
"""

import io
import json
import os
import plistlib
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ai.memory_store import MemoryStore
from deepdive.iac_hunter import hunt_program_iac
from deepdive.mobile_analyzer import analyze_apk, analyze_ipa, analyze_program_mobile_apps
from pipeline.fingerprint_hunter import (
    compute_favicon_mmh3,
    compute_stack_sig,
    correlate_fingerprint_across_programs,
    extract_csp_and_header_domains,
    mmh3_32,
    query_shodan_fingerprint,
)
import common


class TestPhase12ReconFingerprints(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # 1. mmh3_32 Favicon Hash + Cross-Program Fingerprints + Shodan Guard
    # ------------------------------------------------------------------
    def test_mmh3_favicon_and_shodan_credit_guard(self):
        # Standard mmh3_32 sanity vectors (seed=0)
        self.assertEqual(mmh3_32(b""), 0)
        self.assertEqual(mmh3_32(b"hello"), 613153351)
        # Shodan-style base64-wrapped favicon hash (deterministic signed 32-bit int)
        fav_hash = compute_favicon_mmh3(b"fake-ico-jenkins-bytes-1234567890")
        self.assertIsInstance(fav_hash, int)
        self.assertEqual(compute_favicon_mmh3(b"fake-ico-jenkins-bytes-1234567890"), fav_hash)

        sig = compute_stack_sig("nginx", "Jenkins Dashboard", "<html>Dashboard</html>", {"X-Powered-By": "Jetty"})
        self.assertTrue(sig.startswith("stack:"))

        # MemoryStore cross-program correlation (0 credits)
        db_path = self.tmp / "recon.db"
        store = MemoryStore(db_path=db_path)
        store.record_fingerprint(
            "favicon_mmh3", str(fav_hash), "prog_alpha", "https://ci.alpha.com",
            root_domain="alpha.com", status_code=200, vuln_tag="exposed_jenkins",
        )
        store.record_fingerprint(
            "favicon_mmh3", str(fav_hash), "prog_beta", "https://build.beta.io",
            root_domain="beta.io", status_code=200,
        )
        matches = store.find_cross_program_matches(str(fav_hash), exclude_program="prog_alpha")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["program_handle"], "prog_beta")

        vuln_clones = store.hunt_by_vuln_tag("exposed_jenkins")
        self.assertEqual({m["program_handle"] for m in vuln_clones}, {"prog_alpha", "prog_beta"})

        # Credit protection: Shodan API must NOT be hit when SHODAN_AUTO_QUERY=0 unless use_shodan=True
        with patch.dict(os.environ, {"SHODAN_API_KEY": "test_key", "SHODAN_AUTO_QUERY": "0"}), \
             patch("pipeline.fingerprint_hunter.requests.get") as mock_get:
            res_guarded = query_shodan_fingerprint("favicon_mmh3", str(fav_hash), use_shodan=False)
            self.assertEqual(res_guarded["status"], "skipped_credit_guard")
            mock_get.assert_not_called()

        # Explicit opt-in hits Shodan and filters hosts strictly by program scope
        fake_shodan = MagicMock(status_code=200)
        fake_shodan.json.return_value = {
            "matches": [
                {"ip_str": "1.2.3.4", "port": 8080, "hostnames": ["jenkins.beta.io"], "domains": ["beta.io"]},
                {"ip_str": "5.6.7.8", "port": 8080, "hostnames": ["unrelated.other.org"], "domains": ["other.org"]},
            ]
        }
        targets_file = self.tmp / "out" / "targets.jsonl"
        targets_file.parent.mkdir(parents=True, exist_ok=True)
        targets_file.write_text(json.dumps({
            "handle": "prog_beta", "wildcards": ["*.beta.io"], "root_domains": ["beta.io"]
        }) + "\n", encoding="utf-8")

        with patch.object(common, "OUT", targets_file.parent), \
             patch("pipeline.fingerprint_hunter.load_program_record", side_effect=common.load_program_record), \
             patch.dict(os.environ, {"SHODAN_API_KEY": "test_key", "SHODAN_AUTO_QUERY": "0"}), \
             patch("pipeline.fingerprint_hunter.requests.get", return_value=fake_shodan):
            res_optin = query_shodan_fingerprint("favicon_mmh3", str(fav_hash), program_handle="prog_beta", use_shodan=True)
            self.assertEqual(res_optin["status"], "ok")
            self.assertEqual(len(res_optin["matches"]), 1)
            self.assertIn("jenkins.beta.io", res_optin["matches"][0]["hostnames"])
            self.assertNotIn("unrelated.other.org", str(res_optin))

        corr = correlate_fingerprint_across_programs(str(fav_hash), program_handle="prog_alpha", memory_db_path=db_path)
        self.assertEqual(len(corr["local_matches"]), 2)

    # ------------------------------------------------------------------
    # 2. Pure-Python APK + IPA Parsing & Mobile Host Export
    # ------------------------------------------------------------------
    def test_apk_and_ipa_synthetic_parsing_and_secret_redaction(self):
        apk_path = self.tmp / "acme-1.0.apk"
        manifest_xml = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                  package="com.acme.wallet" android:versionName="1.0.0" android:versionCode="10">
          <application android:debuggable="true" android:allowBackup="true">
            <activity android:name="com.acme.wallet.DeepLinkActivity" android:exported="true">
              <intent-filter>
                <data android:scheme="acmewallet" android:host="oauth-callback" />
              </intent-filter>
            </activity>
          </application>
        </manifest>
        """
        fake_dex_bytes = (
            b"dex\n035\x00"
            + b"https://mobile-internal.acme.com/api/v1/wallet/balance\x00"
            + b"https://evil-thirdparty.org/track\x00"
            + b"https://acme-mobile-assets.s3.amazonaws.com/config\x00"
            + b"ghp_1234567890abcdefghij1234567890abcdef\x00"
        )
        with zipfile.ZipFile(apk_path, "w") as zf:
            zf.writestr("AndroidManifest.xml", manifest_xml.encode("utf-8"))
            zf.writestr("classes.dex", fake_dex_bytes)
            zf.writestr("assets/endpoints.json", '{"graphql": "/graphql/v1/mobile"}')

        prog = {
            "handle": "acme",
            "wildcards": ["*.acme.com"],
            "root_domains": ["acme.com"],
            "mobile": [{"platform": "GOOGLE_PLAY_APP_ID", "endpoint": "com.acme.wallet"}],
        }

        apk_res = analyze_apk(apk_path, prog=prog)
        self.assertEqual(apk_res["manifest"]["package"], "com.acme.wallet")
        self.assertTrue(apk_res["manifest"]["debuggable"])
        self.assertIn("activity:com.acme.wallet.DeepLinkActivity", apk_res["manifest"]["exported_components"])
        self.assertIn("acmewallet://oauth-callback", apk_res["manifest"]["deep_links"])
        self.assertIn("mobile-internal.acme.com", apk_res["in_scope_hosts"])
        self.assertNotIn("evil-thirdparty.org", apk_res["in_scope_hosts"])
        self.assertIn("/api/v1/wallet/balance", apk_res["endpoints"])
        self.assertIn("/graphql/v1/mobile", apk_res["endpoints"])
        self.assertIn("acme-mobile-assets.s3.amazonaws.com", apk_res["cloud_buckets"])
        # Extracted secrets must be redacted before return/storage
        if apk_res["secrets"]:
            for sec in apk_res["secrets"]:
                self.assertNotIn("1234567890abcdefghij1234567890abcdef", sec["preview"])

        # Synthetic IPA parsing
        ipa_path = self.tmp / "acme-ios.ipa"
        plist_bytes = plistlib.dumps({
            "CFBundleIdentifier": "com.acme.ios",
            "CFBundleShortVersionString": "2.4.1",
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["acmeios"]}],
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
        })
        with zipfile.ZipFile(ipa_path, "w") as zf:
            zf.writestr("Payload/AcmeApp.app/Info.plist", plist_bytes)
            zf.writestr("Payload/AcmeApp.app/AcmeApp", b"\xfe\xed\xfa\xcfhttps://ios-api.acme.com/v2/session\x00")

        ipa_res = analyze_ipa(ipa_path, prog=prog)
        self.assertEqual(ipa_res["info_plist"]["bundle_id"], "com.acme.ios")
        self.assertIn("acmeios", ipa_res["info_plist"]["url_schemes"])
        self.assertIn("ios-api.acme.com", ipa_res["in_scope_hosts"])

        # Orchestrated program run exports mobile_hosts.txt into RECON/<handle>/
        apps_dir = self.tmp / "apps"
        (apps_dir / "acme").mkdir(parents=True)
        (apps_dir / "acme" / "acme-1.0.apk").write_bytes(apk_path.read_bytes())
        recon_dir = self.tmp / "recon"
        with patch("deepdive.mobile_analyzer.RECON", recon_dir), \
             patch.dict(os.environ, {"ARCHRECON_DISABLE_APKEEP": "1"}):
            summary = analyze_program_mobile_apps(
                prog,
                apps_dir=apps_dir,
                versions_dir=self.tmp / "versions",
                findings_out=self.tmp / "mobile_findings.jsonl",
            )
        self.assertIn("mobile-internal.acme.com", summary["in_scope_hosts"])
        mh_file = recon_dir / "acme" / "mobile_hosts.txt"
        self.assertTrue(mh_file.exists())
        self.assertIn("mobile-internal.acme.com", mh_file.read_text(encoding="utf-8"))

    # ------------------------------------------------------------------
    # 3. CSP & Security Header Domain Mining
    # ------------------------------------------------------------------
    def test_csp_header_domain_mining_filters_public_noise(self):
        headers = {
            "Content-Security-Policy": (
                "default-src 'self'; "
                "connect-src https://internal-auth.acme.com https://telemetry.acme-ops.io https://www.google-analytics.com; "
                "script-src https://cdn.jsdelivr.net https://assets-stg.acme.com;"
            ),
            "Report-To": '{"endpoints":[{"url":"https://csp-collector.acme.com/report"}]}',
            "X-SourceMap": "https://maps-staging.acme.com/app.js.map",
        }
        hosts = extract_csp_and_header_domains(headers)
        self.assertIn("internal-auth.acme.com", hosts)
        self.assertIn("assets-stg.acme.com", hosts)
        self.assertIn("csp-collector.acme.com", hosts)
        self.assertIn("maps-staging.acme.com", hosts)
        self.assertNotIn("www.google-analytics.com", hosts)
        self.assertNotIn("cdn.jsdelivr.net", hosts)

    # ------------------------------------------------------------------
    # 4. IaC / Leaked DevOps Config Hunter
    # ------------------------------------------------------------------
    def test_iac_hunter_dockerhub_github_and_secret_redaction(self):
        prog = {
            "handle": "acme",
            "name": "Acme Corp",
            "wildcards": ["*.acme.com"],
            "root_domains": ["acme.com"],
        }
        dh_hits = [{
            "source": "dockerhub",
            "repository": "acme/deployer",
            "url": "https://hub.docker.com/r/acme/deployer",
            "text": "API_URL=https://deploy-internal.acme.com AWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF",
        }]
        gh_hits = {
            "status": "ok",
            "items": [{
                "source": "github_code_search",
                "repository": "acme-dev/infra",
                "path": "prod/terraform.tfstate",
                "url": "https://github.com/acme-dev/infra/blob/main/prod/terraform.tfstate",
                "text": "endpoint=https://vault-stg.acme.com token=ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            }],
        }
        out_file = self.tmp / "iac_findings.jsonl"
        with patch("deepdive.iac_hunter.search_dockerhub_org", return_value=dh_hits), \
             patch("deepdive.iac_hunter.search_github_iac", return_value=gh_hits):
            res = hunt_program_iac(prog, out_file=out_file)

        self.assertEqual(res["findings_count"], 2)
        self.assertIn("deploy-internal.acme.com", res["discovered_in_scope_hosts"])
        self.assertIn("vault-stg.acme.com", res["discovered_in_scope_hosts"])
        raw_written = out_file.read_text(encoding="utf-8")
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz0123456789", raw_written)


if __name__ == "__main__":
    unittest.main()
