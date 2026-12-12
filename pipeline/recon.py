#!/usr/bin/env python3
"""
Stage 2 — Automated Recon Orchestrator.

Per program (respecting its RoE recon_mode from stage 1):
  passive (always): subfinder on root domains
  probe/full:       httpx live probing with the program's REQUIRED identity
                    header / user-agent, then signals written in the exact
                    JSONL shape ArchHunter's Runtime normalizer consumes
                    (url, status_code, content_type, server, title, tech).

Outputs per program in recon/<handle>/:
  subs.txt, alive.txt, signals.jsonl
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urljoin, urlparse

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import OUT, RECON, STATE, CONFIG, AUTH_SESSIONS, find_tool, extract_root_domain, atomic_json_dump, check_action_policy, harden_permissions, is_non_routable_ip, check_host_non_routable, is_host_in_program_scope, is_host_bounty_eligible  # noqa: E402

HEXISH = re.compile(r"^[0-9a-f]{16,}$", re.I)

# Pre-compiled keyword regex cache to eliminate overhead in inner loops (P3-2)
KEYWORD_PATTERNS = {
    cat: [(k, re.compile(rf"(^|[-_.]){re.escape(k)}([-_.]|$)|\b{re.escape(k)}\b", re.I))
          for k in CONFIG.get("keywords", {}).get(cat, [])]
    for cat in ("env", "admin", "infra", "api")
}


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def which(binary):
    p = find_tool(binary)
    if not p or not shutil.which(p):
        sys.exit(f"[!] '{binary}' not found in PATH. Install it first.")
    return p


def label_score(host: str, keywords: dict, weights: dict) -> tuple[int, list]:
    """Heuristic pre-probe ranking of a hostname by its DNS labels."""
    labels = host.split(".")[0].split("-") + host.split(".")[0].split("_")
    labels_l = [l.lower() for l in labels if l]
    joined = " ".join(labels_l)
    score, reasons = 0, []
    for cat in ("env", "admin", "infra", "api"):
        compiled_list = KEYWORD_PATTERNS.get(cat) or [(k, re.compile(rf"(^|[-_.]){re.escape(k)}([-_.]|$)|\b{re.escape(k)}\b", re.I)) for k in keywords.get(cat, [])]
        hits = [k for k, pat in compiled_list if pat.search(joined)]
        if hits:
            score += weights[cat] + 3 * (len(hits) - 1)
            reasons.append(f"{cat}:{','.join(hits[:3])}")
    if HEXISH.match(host.split(".")[0]):
        score -= 15
        reasons.append("random-ish")
    return score, reasons


_HOST_CHAR_RE = re.compile(r"^[a-z0-9._-]{1,253}$")
_REPEATED_DNS_CHAR_RE = re.compile(r"(.)\1{7,}")


def is_garbled_hostname(host: str) -> bool:
    """Reject RFC-invalid labels (>63 chars) and corrupted passive-DNS spam (>120 chars / repeated chars)."""
    s = (host or "").strip().lower().rstrip(".")
    if not s:
        return True
    if len(s) > 120:
        return True
    labels = s.split(".")
    if any(not lbl or len(lbl) > 63 for lbl in labels):
        return True
    if any(_REPEATED_DNS_CHAR_RE.search(lbl) for lbl in labels[:-1]):
        return True
    return False


def _normalize_discovered_host(raw: str, domain: str) -> str:
    """Clean wildcard prefixes/whitespace and verify host belongs to `domain`."""
    s = (raw or "").strip().lower().rstrip(".")
    if s.startswith("*."):
        s = s[2:]
    if not s or "@" in s or " " in s or not _HOST_CHAR_RE.match(s):
        return ""
    if is_garbled_hostname(s):
        return ""
    if s == domain or s.endswith("." + domain):
        return s
    return ""


def fetch_passive_crtsh(domain: str, timeout: int = 10) -> set:
    """Lightweight binary-free passive subdomain discovery via crt.sh JSON API."""
    found = set()
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return found
    try:
        url = f"https://crt.sh/?q={quote('%.' + d)}&output=json"
        r = requests.get(url, timeout=timeout, headers={"Accept": "application/json", "User-Agent": "ArchRecon/1.0"})
        if r.status_code != 200 or not r.text.strip():
            return found
        entries = r.json()
        if not isinstance(entries, list):
            return found
        for item in entries:
            if not isinstance(item, dict):
                continue
            for field in ("name_value", "common_name"):
                val = item.get(field)
                if not val:
                    continue
                for raw in str(val).splitlines():
                    h = _normalize_discovered_host(raw, d)
                    if h:
                        found.add(h)
    except Exception:
        pass
    return found


def fetch_passive_certspotter(domain: str, timeout: int = 10) -> set:
    """Lightweight binary-free passive subdomain discovery via CertSpotter v1 API."""
    found = set()
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return found
    try:
        url = (
            f"https://api.certspotter.com/v1/issuances"
            f"?domain={quote(d)}&include_subdomains=true&expand=dns_names"
        )
        headers = {"Accept": "application/json", "User-Agent": "ArchRecon/1.0"}
        token = os.environ.get("CERTSPOTTER_API_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        r = requests.get(url, timeout=timeout, headers=headers)
        if r.status_code != 200 or not r.text.strip():
            return found
        entries = r.json()
        if not isinstance(entries, list):
            return found
        for item in entries:
            if not isinstance(item, dict):
                continue
            for dns_name in (item.get("dns_names") or []):
                h = _normalize_discovered_host(str(dns_name), d)
                if h:
                    found.add(h)
    except Exception:
        pass
    return found


def _discover_single_domain(
    d: str,
    subfinder_bin,
    assetfinder_bin,
    findomain_bin,
    use_passive_apis: bool = None,
) -> set:
    found = set()
    d = d.strip().lower()
    if not d:
        return found

    if use_passive_apis is None:
        use_passive_apis = bool(CONFIG.get("passive_api_sources", True))

    # 1. subfinder
    if subfinder_bin and shutil.which(subfinder_bin):
        try:
            r = subprocess.run([subfinder_bin, "-d", d, "-silent", "-timeout", "5", "-max-time", "1"],
                               capture_output=True, text=True, timeout=CONFIG.get("subfinder_timeout", 70))
            for line in r.stdout.splitlines():
                h = _normalize_discovered_host(line, d)
                if h:
                    found.add(h)
        except subprocess.TimeoutExpired as exc:
            if exc.stdout:
                out_text = exc.stdout.decode("utf-8", errors="ignore") if isinstance(exc.stdout, bytes) else exc.stdout
                for line in out_text.splitlines():
                    h = _normalize_discovered_host(line, d)
                    if h:
                        found.add(h)
            print(f"\n      [!] subfinder timeout on {d}", end="")
        except Exception:
            pass

    # 2. assetfinder
    if assetfinder_bin and shutil.which(assetfinder_bin):
        try:
            r = subprocess.run([assetfinder_bin, "--subs-only", d],
                               capture_output=True, text=True, timeout=20)
            for line in r.stdout.splitlines():
                h = _normalize_discovered_host(line, d)
                if h:
                    found.add(h)
        except Exception:
            pass

    # 3. findomain
    if findomain_bin and shutil.which(findomain_bin):
        try:
            r = subprocess.run([findomain_bin, "-t", d, "-q"],
                               capture_output=True, text=True, timeout=20)
            for line in r.stdout.splitlines():
                h = _normalize_discovered_host(line, d)
                if h:
                    found.add(h)
        except Exception:
            pass

    # 4. Lightweight no-binary passive APIs (crt.sh + certspotter)
    if use_passive_apis:
        found.update(fetch_passive_crtsh(d))
        found.update(fetch_passive_certspotter(d))

    return found


def run_subdomain_discovery(domains: list) -> set:
    """Multi-tool passive subdomain discovery combining subfinder, assetfinder, and findomain in parallel."""
    import concurrent.futures
    subs = set()
    subfinder_bin = find_tool("subfinder")
    assetfinder_bin = find_tool("assetfinder")
    findomain_bin = find_tool("findomain")

    clean_domains = [d.strip().lower() for d in domains if d.strip()]
    if not clean_domains:
        return subs

    max_workers = min(8, len(clean_domains))
    if max_workers <= 1:
        for d in clean_domains:
            subs.update(_discover_single_domain(d, subfinder_bin, assetfinder_bin, findomain_bin))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [executor.submit(_discover_single_domain, d, subfinder_bin, assetfinder_bin, findomain_bin)
                       for d in clean_domains]
            for f in concurrent.futures.as_completed(futures):
                try:
                    subs.update(f.result())
                except Exception:
                    pass

    return subs


def build_probe_headers(prog: dict) -> list:
    headers = []
    h = prog.get("required_header")
    if h and ":" in h:
        headers.append(h.strip())
    # authenticated recon: attach your registered session if configured
    for key, sess in AUTH_SESSIONS.items():
        key_l = key.lower()
        roots = [r.lower() for r in prog.get("root_domains", [])]
        if key_l == prog["handle"].lower() or any(
                r == key_l or r.endswith("." + key_l) or key_l.endswith("." + r)
                for r in roots):
            if sess.get("cookies"):
                headers.append(f"Cookie: {sess['cookies']}")
            for k, v in (sess.get("headers") or {}).items():
                headers.append(f"{k}: {v}")
            break
    return headers


def probe(subs: list, prog: dict, outdir: Path, max_duration: int | None = None) -> list:
    """httpx probing; returns list of signal dicts (ArchHunter Runtime compatible)."""
    policy_res = check_action_policy("httpx_probe", prog=prog)
    if not policy_res.get("allowed"):
        print(f"    [!] httpx probe skipped for @{prog.get('handle')}: {policy_res.get('reason')}")
        return []

    base_rl = int(CONFIG["httpx_rate_limit"])
    eff_rps = policy_res.get("effective_rps")
    rl_val = min(base_rl, max(1, int(eff_rps))) if eff_rps is not None else base_rl
    threads_val = min(int(CONFIG["httpx_threads"]), max(2, rl_val))

    # CRITICAL: never forget the apex and www — subfinder output alone is
    # mostly stale passive-source records (verified: NXDOMAIN-heavy).
    bounty_strict = bool(os.environ.get("ARCHRECON_BOUNTY_ONLY") == "1" or CONFIG.get("bounty_only"))
    scope_check_fn = is_host_bounty_eligible if bounty_strict else is_host_in_program_scope
    probe_set = {
        h for h in subs
        if not is_garbled_hostname(h) and scope_check_fn(h, prog)[0]
    }
    active_roots = (prog.get("bounty_root_domains") if (bounty_strict and "bounty_root_domains" in prog) else prog["root_domains"])
    for root in active_roots:
        if scope_check_fn(root, prog)[0]:
            probe_set.add(root)
        www_root = f"www.{root}"
        if scope_check_fn(www_root, prog)[0]:
            probe_set.add(www_root)
    ranked = sorted(((label_score(s, CONFIG["keywords"], CONFIG["weights"])[0], s)
                     for s in probe_set), reverse=True)
    capped = [s for _, s in ranked[:CONFIG["max_subs_per_program"]]]

    cmd = [which("httpx"), "-json", "-silent", "-no-color",
           "-ports", CONFIG["httpx_ports"],
           "-rl", str(rl_val),
           "-threads", str(threads_val),
           "-timeout", str(CONFIG["httpx_timeout"]),
           "-response-size-to-read", "512000",
           "-status-code", "-content-length", "-title", "-tech-detect", "-follow-redirects"]
    headers = build_probe_headers(prog)
    for h in headers:
        cmd += ["-H", h]
    ua = prog.get("required_user_agent")
    if ua:
        cmd += ["-ua", ua]

    with open(outdir / "probe_input.txt", "w") as f:
        f.write("\n".join(capped) + "\n")

    budget = int(max_duration) if max_duration is not None else int(CONFIG.get("httpx_max_duration", 300))
    signals = []
    timed_out = threading.Event()
    with open(outdir / "probe_input.txt") as fin, \
         open(outdir / "httpx_raw.jsonl", "w") as fout:
        proc = subprocess.Popen(cmd, stdin=fin, stdout=subprocess.PIPE, text=True, bufsize=1)
        assert proc.stdout is not None

        def _on_timeout():
            timed_out.set()
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

        timer = threading.Timer(budget, _on_timeout) if budget > 0 else None
        if timer is not None:
            timer.daemon = True
            timer.start()

        dns_cache: dict = {}
        try:
            for line in proc.stdout:
                fout.write(line)
                try:
                    hx = json.loads(line)
                except json.JSONDecodeError:
                    continue
                def hxget(hx, snake, dash):
                    v = hx.get(snake)
                    return v if v is not None else hx.get(dash)

                hx_url = hx.get("url") or hx.get("input") or ""
                url_host = (urlparse(str(hx_url)).hostname or "").strip().lower()
                is_literal_loopback = url_host in ("127.0.0.1", "::1", "localhost")
                raw_ips = []
                a_vals = hx.get("a")
                if isinstance(a_vals, list):
                    raw_ips.extend(str(ip).strip() for ip in a_vals if ip)
                elif isinstance(a_vals, str) and a_vals.strip():
                    raw_ips.append(a_vals.strip())
                for k_ip in ("host_ip", "host"):
                    val_ip = str(hx.get(k_ip) or "").strip()
                    if val_ip:
                        raw_ips.append(val_ip)
                if not is_literal_loopback:
                    if any(is_non_routable_ip(ip) for ip in raw_ips):
                        continue
                    blocked_dns, _ = check_host_non_routable(str(hx_url), allow_literal_loopback=True, dns_cache=dns_cache)
                    if blocked_dns:
                        continue

                final_url = hx.get("final_url") or hx.get("final-url") or ""
                final_host = (urlparse(final_url).hostname or "").lower() if final_url else ""
                chain_codes = hx.get("chain_status_codes") or hx.get("chain-status-codes") or []
                sig_row = {
                    "url": hx_url,
                    "status_code": hxget(hx, "status_code", "status-code"),
                    "content_type": hxget(hx, "content_type", "content-type") or "",
                    "server": hxget(hx, "server", "webserver") or "",
                    "title": hx.get("title") or "",
                    "tech": hx.get("tech") or [],
                    "content_length": hxget(hx, "content_length", "content-length"),
                    "program": prog["handle"],
                    "root_domain": extract_root_domain(hx.get("url") or hx.get("input") or hx.get("host") or ""),
                    "ts": now_iso(),
                }
                if raw_ips:
                    sig_row["resolved_ips"] = list(dict.fromkeys(raw_ips))[:6]
                if final_url:
                    sig_row["final_url"] = str(final_url)[:350]
                if final_host:
                    sig_row["final_host"] = final_host
                if chain_codes:
                    sig_row["chain_status_codes"] = chain_codes
                    sig_row["redirect_hops"] = max(0, len(chain_codes) - 1)
                if hx.get("cname"):
                    sig_row["cname"] = hx.get("cname")
                if hx.get("cdn_name"):
                    sig_row["cdn_name"] = hx.get("cdn_name")
                signals.append(sig_row)
        finally:
            if timer is not None:
                timer.cancel()
            try:
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass

    if timed_out.is_set():
        print(f"      [!] httpx reached {budget}s budget on @{prog.get('handle')} — keeping {len(signals)} partial signal(s)")
    with open(outdir / "alive.txt", "w") as f:
        f.write("\n".join(s["url"] for s in signals if s["url"]) + "\n")
    for fn in ("probe_input.txt", "httpx_raw.jsonl", "alive.txt"):
        harden_permissions(outdir / fn)
    return signals


_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
_MODULE_PRELOAD_RE = re.compile(r'<link[^>]+href=["\']([^"\']+\.m?js(?:\?[^"\']*)?)["\']', re.I)
_NONCE_RE = re.compile(r'nonce=["\'][^"\']{6,}["\']', re.I)
_CSRF_META_RE = re.compile(r'(<meta[^>]+(?:csrf|xsrf|token)[^>]+content=["\'])[^"\']+(["\'])', re.I)
_ISO_TS_RE = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?')
_EPOCH_RE = re.compile(r'\b1[6-9]\d{8,11}\b')


def normalize_html_for_hash(html_text: str) -> str:
    """Strip dynamic nonces, CSRF tokens, and volatile timestamps before hashing."""
    s = html_text or ""
    s = _NONCE_RE.sub('nonce=""', s)
    s = _CSRF_META_RE.sub(r'\1[CSRF]\2', s)
    s = _ISO_TS_RE.sub("[TS]", s)
    s = _EPOCH_RE.sub("[EPOCH]", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def compute_smart_content_hash(html_text: str) -> str:
    """Compute a stable SHA-256[:16] fingerprint resilient to dynamic timestamps/nonces."""
    norm = normalize_html_for_hash(html_text)
    if not norm:
        return ""
    return hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest()[:16]


_THIN_JS_REDIRECT_RE = re.compile(
    r"(?:window\.location(?:\.href)?\s*=|location\.replace\s*\(|location\.assign\s*\(|"
    r"<meta[^>]+http-equiv=[\"']refresh[\"']|"
    r"\b(?:has been retired|has been deprecated|moved permanently)\b)",
    re.I,
)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def extract_js_urls_from_html(html_text: str, base_url: str) -> list:
    """Extract sorted unique script URLs referenced in an HTML page."""
    if not html_text:
        return []
    found = set()
    for pat in (_SCRIPT_SRC_RE, _MODULE_PRELOAD_RE):
        for raw in pat.findall(html_text[:400000]):
            raw = raw.strip()
            if not raw or raw.startswith("data:") or raw.startswith("javascript:"):
                continue
            full = urljoin(base_url, raw)
            parsed = urlparse(full)
            if parsed.scheme in ("http", "https"):
                found.add(full)
    return sorted(found)


def _headers_list_to_dict(hdr_list: list) -> dict:
    out = {}
    for h in hdr_list or []:
        if ":" in h:
            k, v = h.split(":", 1)
            out[k.strip()] = v.strip()
    return out


_SPA_SHELL_MARKERS = (
    "data-beasties-container",
    "ng-version=",
    "<app-root",
    'id="root"',
    'id="app"',
    'id="__next"',
)


def _detect_spa_catchall(
    orig_url: str,
    final_url: str,
    body: str,
    body_hash: str,
    resp_hdrs: dict,
    sig: dict,
    stealth_get_fn,
    hdrs: dict,
) -> bool:
    """Probe one nonexistent path on root 200 HTML hosts to flag identical SPA catch-all shells."""
    if not body or not body_hash or len(body) < 256:
        return False
    if sig.get("redirect_host"):
        return False
    fp = urlparse(final_url)
    if (fp.path or "/") not in ("", "/"):
        return False
    ct = str(resp_hdrs.get("Content-Type") or sig.get("content_type") or "html").lower()
    if "html" not in ct:
        return False
    p = urlparse(orig_url)
    if p.scheme not in ("http", "https") or not p.netloc:
        return False
    ctrl_url = f"{p.scheme}://{p.netloc}/__archrecon_404_check_9x2a"
    try:
        ctrl_r = stealth_get_fn(ctrl_url, requests_fn=requests.get, headers=hdrs, timeout=5, verify=False, allow_redirects=False)
    except Exception:
        return False
    if getattr(ctrl_r, "status_code", None) != 200:
        return False
    ctrl_body = (getattr(ctrl_r, "text", None) or "")[:300000]
    if not ctrl_body:
        return False
    if compute_smart_content_hash(ctrl_body) == body_hash:
        return True
    body_low = body[:8000].lower()
    ctrl_low = ctrl_body[:8000].lower()
    has_spa_marker = any(m in body_low and m in ctrl_low for m in _SPA_SHELL_MARKERS)
    close_len = abs(len(ctrl_body) - len(body)) <= max(64, int(len(body) * 0.02))
    if has_spa_marker and close_len:
        return True
    # Catch size-identical nonce-varying widget/SPA catch-all shells even without framework markers
    tight_len = len(body) >= 256 and abs(len(ctrl_body) - len(body)) <= max(32, int(len(body) * 0.01))
    if tight_len:
        t1 = _TITLE_RE.search(body_low)
        t2 = _TITLE_RE.search(ctrl_low)
        s1 = " ".join(t1.group(1).split()) if t1 else ""
        s2 = " ".join(t2.group(1).split()) if t2 else ""
        if s1 == s2:
            return True
    return False


def enrich_signals_snapshot(signals: list, prog: dict, max_hosts: int = 0) -> list:
    """
    Lightweight concurrent HTML snapshot enrichment adding `content_hash` and
    `js_urls` to live HTTP signals so diff_monitor.py detects new JS bundles
    and smart content changes without noisy false positives.
    """
    if not signals:
        return signals
    if max_hosts <= 0:
        max_hosts = int(CONFIG.get("hot_watch", {}).get("diff_enrichment_max_hosts", 25))
    hdrs = _headers_list_to_dict(build_probe_headers(prog))
    ua = prog.get("required_user_agent")
    if ua:
        hdrs["User-Agent"] = ua

    candidates = [
        s for s in signals
        if s.get("url")
        and not s.get("content_hash")
        and (s.get("status_code") in (200, 301, 302, 307, 308, 401, 403))
        and ("html" in (s.get("content_type") or "").lower() or not s.get("content_type"))
    ][:max_hosts]
    if not candidates:
        return signals

    import concurrent.futures
    from common import is_host_in_program_scope
    from pipeline.fingerprint_hunter import (
        analyze_set_cookie_headers,
        compute_stack_sig,
        extract_auth_surface_from_html,
        extract_csp_and_header_domains,
        extract_intelligence_headers,
        fetch_favicon_hash,
    )

    from ai.stealth_http import stealth_get

    fav_checked_hosts = set()

    def _fetch_one(sig: dict):
        u = sig["url"]
        try:
            use_verify = u.lower().startswith("https://")
            try:
                r = stealth_get(u, requests_fn=requests.get, headers=hdrs, timeout=6, verify=use_verify, allow_redirects=True)
            except requests.exceptions.SSLError:
                sig["cert_invalid"] = True
                r = stealth_get(u, requests_fn=requests.get, headers=hdrs, timeout=6, verify=False, allow_redirects=True)
            except Exception as tls_exc:
                err_low = str(tls_exc).lower()
                if use_verify and ("ssl" in err_low or "certificate" in err_low):
                    sig["cert_invalid"] = True
                    r = stealth_get(u, requests_fn=requests.get, headers=hdrs, timeout=6, verify=False, allow_redirects=True)
                else:
                    raise
            body = (r.text or "")[:300000]
            final_url = str(getattr(r, "url", None) or u)
            sig["content_hash"] = compute_smart_content_hash(body)
            sig["js_urls"] = extract_js_urls_from_html(body, final_url)
            if len(body) < 5000 and _THIN_JS_REDIRECT_RE.search(body):
                sig["thin_js_redirect"] = True

            # Cross-domain & same-host redirect tracking (e.g., SSO pilot/staging hops & /login gates)
            orig_host = (urlparse(u).hostname or "").lower()
            final_host = (urlparse(final_url).hostname or "").lower()
            if final_url and final_url != u:
                sig["final_url"] = final_url[:300]
            if final_host and orig_host and final_host != orig_host:
                redir_ok, redir_reason = is_host_in_program_scope(final_host, prog)
                sig["redirect_host"] = final_host
                sig["redirect_in_scope"] = bool(redir_ok and (redir_reason == "in_scope" or not prog))
                sig["redirect_scope_reason"] = redir_reason

            resp_hdrs = dict(getattr(r, "headers", None) or {})

            # Passive security & infrastructure enrichment (read-only)
            cookie_res = analyze_set_cookie_headers(r, final_url)
            if not cookie_res and isinstance(getattr(r, "history", None), (list, tuple)):
                for hop in r.history[:3]:
                    cookie_res = analyze_set_cookie_headers(hop, str(getattr(hop, "url", None) or final_url))
                    if cookie_res:
                        break
            if cookie_res:
                sig["cookie_analysis"] = cookie_res
                if cookie_res.get("issues"):
                    sig["cookie_issues"] = cookie_res["issues"]

            intel_hdrs = extract_intelligence_headers(resp_hdrs)
            if intel_hdrs:
                sig["intel_headers"] = intel_hdrs

            auth_surface = extract_auth_surface_from_html(body, final_url)
            if auth_surface:
                sig["auth_surface"] = auth_surface

            if sig.get("status_code") == 200 and getattr(r, "status_code", None) == 200:
                if _detect_spa_catchall(u, final_url, body, sig["content_hash"], resp_hdrs, sig, stealth_get, hdrs):
                    sig["spa_catchall"] = True

            # Phase 12.4: Extract in-scope domains disclosed by CSP/CORS/Report-To/Link headers
            raw_hdr_hosts = extract_csp_and_header_domains(resp_hdrs)
            if raw_hdr_hosts:
                scoped_hdr_hosts = []
                for h in raw_hdr_hosts:
                    ok, reason = is_host_in_program_scope(h, prog)
                    if ok and (reason == "in_scope" or not prog):
                        scoped_hdr_hosts.append(h)
                if scoped_hdr_hosts:
                    sig["csp_discovered_hosts"] = sorted(set(scoped_hdr_hosts))

            # Phase 12.2: Compute lightweight stack signature & once-per-host favicon mmh3 hash
            sig["stack_sig"] = compute_stack_sig(
                server=sig.get("server") or resp_hdrs.get("Server", ""),
                title=sig.get("title") or "",
                body_text=body[:2000],
                headers=resp_hdrs,
            )
            host_only = final_host or orig_host
            if host_only and host_only not in fav_checked_hosts and len(fav_checked_hosts) < 12:
                fav_checked_hosts.add(host_only)
                fav_h = fetch_favicon_hash(final_url, headers=hdrs, timeout=4)
                if fav_h is not None:
                    sig["favicon_mmh3"] = fav_h
        except Exception:
            pass

    workers = min(6, len(candidates))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(_fetch_one, candidates))

    # Persist collected fingerprints to MemoryStore (0 Shodan credits)
    try:
        from ai.memory_store import MemoryStore
        store = MemoryStore()
        handle = str((prog or {}).get("handle") or "")
        for s in candidates:
            u = s.get("url") or ""
            rd = extract_root_domain(u)
            if s.get("stack_sig"):
                store.record_fingerprint(
                    "stack_sig", s["stack_sig"], handle, u, rd,
                    status_code=int(s.get("status_code") or 0),
                )
            if s.get("favicon_mmh3") is not None:
                store.record_fingerprint(
                    "favicon_mmh3", str(s["favicon_mmh3"]), handle, u, rd,
                    status_code=int(s.get("status_code") or 0),
                )
    except Exception:
        pass
    return signals


def _load_known_urls_for_program(handle: str, sig_file: Path) -> set:
    """Load previously seen URLs from global state.json and per-program signals.jsonl."""
    known = set()
    state_file = STATE / "state.json"
    if state_file.exists():
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
            for u, item in state.items():
                if not handle or item.get("program") == handle:
                    known.add(u)
        except Exception:
            pass
    if sig_file.exists():
        try:
            for line in sig_file.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    item = json.loads(line)
                    if item.get("url"):
                        known.add(item["url"])
        except Exception:
            pass
    return known


def select_hot_paid_programs(targets: list, count: int = 0) -> list:
    """
    Select top 15-20 active PAID programs sorted by priority for fast Hot Watch runs
    without waiting behind 390+ VDP/passive targets.
    """
    if count <= 0:
        count = int(CONFIG.get("hot_watch", {}).get("top_paid_programs", 18))
    paid_active = [
        t for t in targets
        if (t.get("offers_bounties") or t.get("paid"))
        and t.get("recon_mode") in ("full", "probe")
        and (t.get("bounty_root_domains") if "bounty_root_domains" in t else t.get("root_domains"))
    ]
    paid_active.sort(key=lambda t: (-float(t.get("priority") or 0.0), -int(t.get("max_bounty") or 0)))
    return paid_active[:count]


def recon_program(
    prog: dict,
    passive_only: bool = False,
    reuse_subs: bool = False,
    ai_recursive: bool = False,
    hot_only: bool = False,
) -> dict:
    handle = prog["handle"]
    outdir = RECON / handle
    outdir.mkdir(parents=True, exist_ok=True)
    mode = "passive" if (passive_only or prog["recon_mode"] == "passive") else prog["recon_mode"]

    print(f"[*] @{handle}  mode={mode}  policy={prog['automation_policy']}  "
          f"bounty={prog['max_bounty']}  roots={len(prog['root_domains'])}")

    bounty_strict = bool(hot_only or os.environ.get("ARCHRECON_BOUNTY_ONLY") == "1" or CONFIG.get("bounty_only"))
    scope_check_fn = is_host_bounty_eligible if bounty_strict else is_host_in_program_scope
    active_roots = (prog.get("bounty_root_domains") if (bounty_strict and "bounty_root_domains" in prog) else prog["root_domains"])

    subs_file = outdir / "subs.txt"
    if reuse_subs and subs_file.exists():
        subs = {l.strip() for l in subs_file.read_text(encoding="utf-8").splitlines() if l.strip()}
        if bounty_strict:
            subs = {h for h in subs if scope_check_fn(h, prog)[0]}
        print(f"      subdomains: skipped, reusing {len(subs)} saved subdomains")
    else:
        subs = run_subdomain_discovery(active_roots)
        if subs_file.exists():
            prev_subs = {l.strip() for l in subs_file.read_text(encoding="utf-8").splitlines() if l.strip()}
            if prev_subs:
                if not subs:
                    print(f"      [!] discovery returned 0 subdomains — preserving {len(prev_subs)} previous subdomains")
                subs |= prev_subs
        if subs:
            subs = {
                h for h in subs
                if not is_garbled_hostname(h) and scope_check_fn(h, prog)[0]
            }
        if subs or not subs_file.exists():
            with open(subs_file, "w", encoding="utf-8") as f:
                f.write("\n".join(sorted(subs)) + ("\n" if subs else ""))
        print(f"      subdomains: {len(subs)} (subfinder + assetfinder + findomain + passive APIs)")

    sig_file = outdir / "signals.jsonl"
    known_urls = _load_known_urls_for_program(handle, sig_file) if hot_only else set()

    signals = []
    if mode in ("full", "probe") and subs:
        # Merge verified in-scope mobile hosts discovered by mobile_analyzer if present
        mh_file = outdir / "mobile_hosts.txt"
        if mh_file.exists():
            try:
                m_hosts = {l.strip().lower() for l in mh_file.read_text(encoding="utf-8").splitlines() if l.strip()}
                if m_hosts:
                    subs |= m_hosts
            except Exception:
                pass
        signals = probe(sorted(subs), prog, outdir)
        enrich_signals_snapshot(signals, prog)
        csp_added = {h for s in signals for h in (s.get("csp_discovered_hosts") or [])}
        redir_added = {
            s["redirect_host"]
            for s in signals
            if s.get("redirect_host") and s.get("redirect_in_scope") and s.get("redirect_scope_reason") == "in_scope"
        }
        new_discovered = sorted((csp_added | redir_added) - subs)
        if new_discovered:
            subs |= set(new_discovered)
            subs_file.write_text("\n".join(sorted(subs)) + "\n", encoding="utf-8")
            print(f"      [CSP/Redirect Mining] +{len(new_discovered)} new in-scope subdomain(s) queued in subs.txt")
        print(f"      httpx: {len(signals)} alive (capped at {CONFIG['max_subs_per_program']})")
    elif mode == "passive" and subs and not passive_only:
        why = "RoE forbids scanners" if prog["automation_policy"] == "forbidden" else "identity/IntigritiMe not configured"
        print(f"      passive-only ({why})")

    fresh_signals = [s for s in signals if s.get("url") and s["url"] not in known_urls] if hot_only else []
    if hot_only:
        print(f"      [Hot Watch] {len(fresh_signals)} fresh live host(s) detected on @{handle}")
        try:
            atomic_json_dump(
                outdir / "fresh_live_hosts.json",
                {"ts": now_iso(), "handle": handle, "urls": [s["url"] for s in fresh_signals]},
            )
        except Exception:
            pass

    if not signals and mode in ("full", "probe") and subs and sig_file.exists() and sig_file.stat().st_size > 0:
        print("      [!] httpx returned 0 alive signals — preserving previous signals.jsonl")
    else:
        tmp_sig = sig_file.with_suffix(".jsonl.tmp")
        with open(tmp_sig, "w", encoding="utf-8") as f:
            for s in signals:
                f.write(json.dumps(s, ensure_ascii=False) + "\n")
        tmp_sig.replace(sig_file)

        if signals and mode in ("full", "probe"):
            try:
                from pipeline.arch_dfd import run_archhunter_dfd
                dfd_res = run_archhunter_dfd(sig_file, outdir / "dfd", handle)
                dfd_hyps = dfd_res.get("hypotheses") or []
                if dfd_hyps:
                    dfd_sum = dfd_res.get("summary") or {}
                    top_mechs = ", ".join(dict.fromkeys(h.get("mechanism", "") for h in dfd_hyps[:3]))
                    print(
                        f"      [ArchHunter DFD] nodes={dfd_sum.get('total_nodes', 0)} "
                        f"boundaries={dfd_sum.get('total_boundaries', 0)} "
                        f"unique_hyps={len(dfd_hyps)} ({top_mechs})"
                    )
            except Exception:
                pass

    ai_pool = fresh_signals if hot_only else signals
    if ai_recursive and ai_pool:
        try:
            from ai.recursive_orchestrator import RecursiveOrchestrator
            from pipeline.arch_dfd import get_host_dfd_insights, load_dfd_summary
            from pipeline.rank_targets import build_program_baseline, score_signal_with_meta

            ai_cap = int(CONFIG.get("ai", {}).get("ai_max_assets_per_program", 10))
            prog_baseline = build_program_baseline(ai_pool)
            dfd_sum_cache = load_dfd_summary(outdir)
            calibration_map = None
            try:
                from ai.feedback_loop import load_feedback_context_if_available
                calibration_map = load_feedback_context_if_available().get("calibration_map") or None
            except Exception:
                calibration_map = None

            scored_clean: list[tuple[int, dict]] = []
            fp_skipped = 0
            ai_dns_cache: dict = {}
            for s in ai_pool:
                if not (s.get("status_code") in (200, 301, 302, 401, 403) or (500 <= (s.get("status_code") or 0) < 600)):
                    continue
                s_url = str(s.get("url") or "")
                s_host = (urlparse(s_url).hostname or "").strip().lower()
                if s_host not in ("127.0.0.1", "::1", "localhost"):
                    if any(is_non_routable_ip(ip) for ip in (s.get("resolved_ips") or [])):
                        fp_skipped += 1
                        continue
                    if check_host_non_routable(s_url, allow_literal_loopback=True, dns_cache=ai_dns_cache)[0]:
                        fp_skipped += 1
                        continue
                sc, _reasons, qmeta = score_signal_with_meta(
                    s, prog_baseline=prog_baseline, calibration_map=calibration_map
                )
                if qmeta.get("exclude_ai"):
                    fp_skipped += 1
                    continue
                if dfd_sum_cache and s.get("url"):
                    hits = get_host_dfd_insights(dfd_sum_cache, s["url"])
                    if any(h.get("specificity") == "focused" for h in hits):
                        sc += 12
                scored_clean.append((sc, s))

            scored_clean.sort(key=lambda pair: (-pair[0], pair[1].get("status_code") not in (200, 401, 403)))
            interesting = [s for _, s in scored_clean][: max(1, ai_cap)]
            print(
                f"      [AI] Launching autonomous recursive loops on {'fresh hot' if hot_only else 'top'} signals "
                f"({len(interesting)}/{len(scored_clean)} clean, skipped {fp_skipped} FP)..."
            )
            orch = RecursiveOrchestrator(program_handle=handle, output_dir=outdir)
            ai_count = 0
            try:
                for sig in interesting:
                    h = orch.process_signal(sig)
                    if h:
                        ai_count += 1
            finally:
                orch.drain_tasks()
                orch.shutdown(wait=True)
            print(f"      [AI] Completed recursive analysis on {ai_count} assets (Report: {orch.report_file.name}).")
        except Exception as e:
            print(f"      [AI] Warning during AI recursive cycle: {e}")

    res = {"handle": handle, "mode": mode, "subs": len(subs), "alive": len(signals)}
    if hot_only:
        res["fresh"] = len(fresh_signals)
    return res


def load_targets():
    f = OUT / "targets.jsonl"
    if not f.exists():
        sys.exit("[!] out/targets.jsonl missing — run parse_targets.py first")
    progs = [json.loads(l) for l in f.read_text(encoding="utf-8").split("\n") if l.strip()]
    return [p for p in progs if p["root_domains"]]


def main():
    ap = argparse.ArgumentParser(description="Stage 2: recon orchestrator")
    ap.add_argument("--handle", help="recon a single program")
    ap.add_argument("--top", type=int, default=0,
                    help=f"top N programs by priority (default {CONFIG['programs_per_nightly_run']})")
    ap.add_argument("--all", action="store_true", help="all programs (long!)")
    ap.add_argument("--hot-only", action="store_true",
                    help="fast Hot Watch loop on top 15-20 active PAID programs (analyzes fresh live hosts only)")
    ap.add_argument("--hot-count", type=int, default=0,
                    help="number of top paid programs for --hot-only (default config hot_watch.top_paid_programs)")
    ap.add_argument("--passive-only", action="store_true", help="disable httpx everywhere")
    ap.add_argument("--reuse-subs", action="store_true", help="skip subfinder when subs.txt exists")
    ap.add_argument("--ai-recursive", action="store_true", help="enable autonomous AI recursive loops on high-value assets")
    args = ap.parse_args()

    which("subfinder")
    targets = load_targets()

    if args.handle:
        sel = [t for t in targets if t["handle"] == args.handle]
        if not sel:
            sys.exit(f"[!] handle '{args.handle}' not in targets.jsonl")
    elif args.hot_only:
        sel = select_hot_paid_programs(targets, count=args.hot_count)
    elif args.all:
        sel = targets
    else:
        n = args.top or CONFIG["programs_per_nightly_run"]
        sel = targets[:n]

    print(f"[*] Recon plan: {len(sel)} program(s), hot_only={args.hot_only}, passive_only={args.passive_only}\n")
    if not args.passive_only:
        which("httpx")

    summary = []
    for i, prog in enumerate(sel, 1):
        print(f"\n=== [{i}/{len(sel)}] ===")
        try:
            summary.append(recon_program(prog, passive_only=args.passive_only,
                                         reuse_subs=args.reuse_subs,
                                         ai_recursive=args.ai_recursive,
                                         hot_only=args.hot_only))
        except KeyboardInterrupt:
            print("\n[!] interrupted — partial results kept")
            break
        except Exception as e:  # keep the run going across programs
            print(f"      [!] error: {e}")
            summary.append({"handle": prog["handle"], "mode": "error", "subs": 0, "alive": 0})
        time.sleep(CONFIG["inter_program_sleep"])

    print("\n=== SUMMARY ===")
    for s in summary:
        extra = f" fresh={s['fresh']}" if "fresh" in s else ""
        print(f"  @{s['handle']:<26} mode={s['mode']:<8} subs={s['subs']:<5} alive={s['alive']}{extra}")


if __name__ == "__main__":
    main()
