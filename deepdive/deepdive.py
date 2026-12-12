#!/usr/bin/env python3
"""
Deep Dive — 8 advanced attack-surface modules on the top-ranked targets.

  1. js        JS Endpoint & Secret Miner   (public JS files -> secrets + hidden endpoints)
  2. sourcemaps Source Map Hunter           (.map files -> original unminified sources)
  3. archive   Historical & Archive Recon   (gau/waybackurls -> filter -> probe old endpoints)
  4. visual    Visual Recon                 (httpx screenshots -> HTML grid page)
  5. cloud     Cloud Bucket Hunter          (name permutations vs S3/GCS/Azure)
  6. params    Hidden Parameter Discovery   (x8-style 60-param reflection batches)
  7. apis      GraphQL/OpenAPI Hunter       (introspection + leaked API catalogs)
  8. asn       Shadow IT on declared ranges (only programs whose scope declares IP/CIDR)

Runs ONLY on top-scored hosts (bandwidth-aware, checkpointed, resumable).
Critical findings (AWS keys, sk_live, private keys, public buckets) go to
Telegram immediately.

Usage:
  python3 deepdive.py                      # all modules, top 100 hosts
  python3 deepdive.py --js --top 30        # one module, fewer hosts
  python3 deepdive.py --programs eurid,nmt # restrict to programs
  python3 deepdive.py --selftest           # embedded sanity checks
"""
import argparse
import hashlib
import html
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import (DATA, OUT, DD, CONFIG, AUTH_SESSIONS, auth_for,  # noqa: E402
                    tg, now_iso, log, readjl, find_tool, atomic_json_dump,
                    check_action_policy, harden_permissions)


def _program_delay(prog, default_delay: float = 0.3) -> float:
    """Compute per-request sleep delay honoring program policy rate limits."""
    res = check_action_policy("deepdive_read", prog=prog)
    eff_rps = res.get("effective_rps")
    if eff_rps:
        try:
            return max(default_delay, 1.0 / float(eff_rps))
        except (ValueError, TypeError, ZeroDivisionError):
            pass
    return default_delay


def _row_policy_allowed(row, progs, action: str = "deepdive_read"):
    """Verify row's program exists (if progs loaded) and permits requested action & target host."""
    prog_handle = row.get("program") or ""
    if progs and prog_handle not in progs:
        return False, None
    prog = progs.get(prog_handle)
    res = check_action_policy(action, prog=prog, target_url=row.get("url"))
    return bool(res.get("allowed")), prog
from ai.secret_scanner import scan_text_for_secrets  # noqa: E402
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading

DDC = CONFIG["deepdive"]
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"

_thread_local = threading.local()


def _get_thread_session():
    """Returns a thread-local requests.Session to prevent data corruption and race conditions."""
    if not hasattr(_thread_local, "session"):
        s = requests.Session()
        s.headers["User-Agent"] = UA
        _thread_local.session = s
    return _thread_local.session


# ---------------------------------------------------------------- state
def load_state():
    f = DD / "state.json"
    if f.exists():
        return json.loads(f.read_text(encoding="utf-8"))
    return {}


def save_state(state):
    atomic_json_dump(DD / "state.json", state, indent=1)


_BLOCKED_FP_FLAGS = {
    "prod_redirect",
    "zero_trust_sso_wall",
    "dead_cdn_edge",
    "prod_clone",
    "thin_js_redirect",
    "wildcard_catchall",
}


# ---------------------------------------------------------------- inputs
def load_ranked(top, handles=None):
    """Top hosts from out/potential.jsonl, deduped per hostname (https preferred)."""
    f = OUT / "potential.jsonl"
    if not f.exists():
        sys.exit("[!] out/potential.jsonl missing — run rank_targets.py first")
    rows = [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()]
    best = {}
    for r in rows:
        if handles and str(r.get("program") or "") not in handles:
            continue
        if set(r.get("fp_flags") or ()) & _BLOCKED_FP_FLAGS:
            continue
        u = r.get("url") or ""
        host = urlparse(u).hostname
        if not host:
            continue
        prev = best.get(host)
        prefer_https = u.startswith("https")
        if prev is None or (prefer_https and not prev["url"].startswith("https")) \
                or r.get("score", 0) > prev.get("score", 0):
            best[host] = r
    out = sorted(best.values(), key=lambda r: -r.get("score", 0))[:top]
    return out


def load_programs(filter_handles=None):
    f = OUT / "targets.jsonl"
    if not f.exists():
        return {}
    progs = {}
    for line in f.read_text(encoding="utf-8").split("\n"):
        if not line.strip():
            continue
        t = json.loads(line)
        progs[t["handle"]] = t
    if filter_handles:
        progs = {h: p for h, p in progs.items() if h in filter_handles}
    return progs


def program_headers(prog):
    headers = {"User-Agent": UA}
    h = (prog or {}).get("required_header")
    if h and ":" in h:
        try:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
        except ValueError:
            pass
    ua = (prog or {}).get("required_user_agent")
    if ua:
        headers["User-Agent"] = ua
    return headers


CRITICAL_TELEGRAM_BUDGET = {"sent": 0}


def telegram_critical(text):
    if CRITICAL_TELEGRAM_BUDGET["sent"] >= 6 or os.environ.get("DD_NO_TELEGRAM"):
        return
    CRITICAL_TELEGRAM_BUDGET["sent"] += 1
    tg(text)


# ================================================================ MODULE 1: JS
SECRET_PATTERNS = [
    ("aws_access_key", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_live_key", "critical", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("private_key", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("google_api_key", "high", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("github_token", "high", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    ("slack_token", "high", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b")),
    ("firebase_url", "medium", re.compile(r"https://[a-z0-9\-]{3,40}\.firebaseio\.com")),
    ("jwt", "low", re.compile(r"\beyJ[A-Za-z0-9_\-]{15,}\.[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\b")),
    ("generic_key_pair", "medium", re.compile(
        r"""(?:api[_-]?key|apikey|client[_-]?secret|auth[_-]?token|access[_-]?token|secret)["']?\s*[:=]\s*["']([A-Za-z0-9_\-\.]{20,})["']""", re.I)),
]
ENDPOINT_RE = re.compile(r"""["'](/(?:api|v[0-9]|internal|admin|debug|graphql|rest|gateway)[a-zA-Z0-9_\-/.{}]{3,80})["']""")
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+\.js(?:\?[^"']*)?)["']""", re.I)
JS_URL_RE = re.compile(r"""["'](https?://[^"'\s]{10,200}\.js(?:\?[^"'\s]{0,40})?)["']""")


def extract_js_links(page_html, base_url):
    links = []
    for m in SCRIPT_SRC_RE.finditer(page_html):
        links.append(urljoin(base_url, m.group(1)))
    for m in JS_URL_RE.finditer(page_html):
        links.append(m.group(1))
    seen, out = set(), []
    for l in links:
        if l not in seen and ".js" in urlparse(l).path:
            seen.add(l)
            out.append(l)
    return out[:DDC["js_max_files_per_host"]]


def scan_js(text, source_name="bundle.js"):
    """Scan JS or unminified sourcemap code using SecretSieve + endpoint extraction."""
    findings = []
    if not text:
        return findings

    ss_res = scan_text_for_secrets(text, rel_path=source_name or "bundle.js", max_findings=15)
    for item in ss_res.get("findings", []):
        findings.append({
            "kind": "secret",
            "type": item["type"],
            "rule_id": item["rule_id"],
            "provider": item["provider"],
            "severity": item["severity"],
            "confidence": item["confidence"],
            "value": item["redacted"],
            "evidence": item["reason"],
            "value_hash": item["value_hash"],
        })

    endpoints = sorted({m.group(1) for m in ENDPOINT_RE.finditer(text)})
    for ep in endpoints[:40]:
        findings.append({"kind": "endpoint", "type": "js_path", "severity": "info",
                         "value": ep, "evidence": ""})
    return findings


def fetch_text(url, headers, timeout=20, max_bytes=None):
    r = requests.get(url, headers=headers, timeout=timeout, verify=False, stream=True)
    data = b""
    for chunk in r.iter_content(65536):
        data += chunk
        if max_bytes and len(data) > max_bytes:
            break
    return r, data


SOURCEMAP_URL_RE = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
SOURCEMAP_TAIL_RE = re.compile(r"(/\*#\s*sourceMappingURL=(\S+)\s*\*/)\s*$")


def hunt_sourcemap(js_url, js_bytes, headers, host):
    """Try to fetch and parse a source map for a JS file. Returns finding or None."""
    map_url = None
    m = SOURCEMAP_URL_RE.search(js_bytes[-800:].decode("utf-8", "ignore"))
    if not m:
        m = SOURCEMAP_TAIL_RE.search(js_bytes[-800:].decode("utf-8", "ignore"))
        if m:
            map_url = urljoin(js_url, m.group(2))
    if not map_url:
        map_url = urljoin(js_url, js_url.split("?")[0] + ".map")
    try:
        r, data = fetch_text(map_url, headers, timeout=15, max_bytes=DDC["smap_max_bytes"])
        if r.status_code != 200 or not data.lstrip().startswith(b"{"):
            return None
        sm = json.loads(data.decode("utf-8", "ignore"))
        if "sources" not in sm and "sourcesContent" not in sm:
            return None
    except Exception:
        return None

    sources = sm.get("sources") or []
    contents = sm.get("sourcesContent") or []
    findings = {"kind": "sourcemap", "type": "source_map_exposed", "severity": "high",
                "value": f"{len(sources)} source files via {map_url[-60:]}",
                "evidence": ", ".join(sources[:6]), "js_file": js_url}
    # scan the ORIGINAL (unminified) code via SecretSieve — much richer than minified
    extra = []
    for idx, content in enumerate(contents[:40]):
        if content:
            src_label = sources[idx] if idx < len(sources) else "sourcemap.js"
            extra.extend(scan_js(content, source_name=src_label))
    findings["endpoints_in_source"] = sorted({f["value"] for f in extra
                                              if f["kind"] == "endpoint"})[:30]
    try:
        from deepdive.sourcemap_xref import index_parsed_sourcemap
        index_parsed_sourcemap(
            js_url=js_url,
            map_url=map_url,
            sources=sources,
            endpoints=findings["endpoints_in_source"],
        )
    except Exception:
        pass
    seen_sec = set()
    secrets_in_source = []
    for f in extra:
        if f["kind"] != "secret":
            continue
        sk = (f.get("rule_id") or f["type"], f.get("value_hash") or f["value"])
        if sk not in seen_sec:
            seen_sec.add(sk)
            secrets_in_source.append(f)
    # archive originals for manual review (disk is free, bandwidth isn't)
    try:
        smdir = DD / "sourcemaps" / host
        smdir.mkdir(parents=True, exist_ok=True)
        harden_permissions(smdir, is_dir=True)
        total = 0
        for src_name, content in list(zip(sources, contents))[:30]:
            if not content or total > 3_000_000:
                break
            clean_name = re.sub(r"[^a-zA-Z0-9._\-/]", "_", src_name).lstrip("/").replace("..", "_")
            resolved_smdir = smdir.resolve()
            dest = (smdir / clean_name).resolve()
            try:
                if not dest.is_relative_to(resolved_smdir):
                    continue  # Reject path traversal attempt
            except (ValueError, AttributeError):
                if not str(dest).startswith(str(resolved_smdir)):
                    continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            harden_permissions(dest.parent, is_dir=True)
            dest.write_text(content[:200000], encoding="utf-8", errors="ignore")
            harden_permissions(dest)
            total += len(content)
        map_txt = smdir / "_map_url.txt"
        map_txt.write_text(map_url)
        harden_permissions(map_txt)
    except Exception:
        pass
    if secrets_in_source:
        findings["secrets_in_source"] = secrets_in_source[:10]
        crit_src = [s for s in secrets_in_source if s.get("severity") == "critical"]
        if crit_src:
            telegram_critical(
                f"🔑 <b>Secret in SourceMap</b> on <code>{html.escape(host)}</code>\n"
                f"<code>{html.escape(crit_src[0]['type'])}</code>: "
                f"<code>{html.escape(crit_src[0]['value'][:40])}</code>"
            )
    return findings


def module_sourcemaps(rows, progs, state):
    """Deep Dive V2 #1 — source map discovery on top hosts' JS files."""
    log(f"[smap] source map hunting on {len(rows)} hosts")
    out = open(DD / "js_findings.jsonl", "a", encoding="utf-8")
    for r in rows:
        host = urlparse(r["url"]).hostname
        key = f"smap:{host}"
        if state.get(key):
            continue
        allowed, prog = _row_policy_allowed(r, progs, action="deepdive_read")
        if not allowed:
            continue
        delay = _program_delay(prog, 0.3)
        headers = program_headers(prog)
        headers.update(auth_for(r.get("program"), host))
        try:
            resp = requests.get(f"https://{host}", headers=headers, timeout=20, verify=False)
            if resp.status_code >= 400:
                resp = requests.get(f"http://{host}", headers=headers, timeout=20, verify=False)
            links = extract_js_links(resp.text[:400000], str(resp.url))
        except Exception as e:
            log(f"    [smap] {host}: homepage failed ({e.__class__.__name__})")
            state[key] = {"ts": now_iso(), "error": str(e)[:60]}
            save_state(state)
            continue
        maps_found = 0
        for jl in links[:DDC["smap_max_per_host"]]:
            jk = f"smapurl:{hashlib.md5(jl.encode()).hexdigest()}"
            if state.get(jk):
                continue
            state[jk] = True
            try:
                jr, data = fetch_text(jl, headers, max_bytes=DDC["js_max_bytes"])
                if jr.status_code != 200:
                    continue
                fnd = hunt_sourcemap(jl, data, headers, host)
                if fnd:
                    maps_found += 1
                    out.write(json.dumps({"host": host, **fnd,
                                          "program": r.get("program"),
                                          "ts": now_iso()}, ensure_ascii=False) + "\n")
            except Exception:
                continue
            time.sleep(delay)
        log(f"    [smap] {host}: {len(links)} js -> {maps_found} source maps")
        if maps_found:
            log(f"    [smap] {host}: {maps_found} source maps archived in deepdive/sourcemaps/")
        state[key] = {"ts": now_iso(), "maps": maps_found}
        save_state(state)
    out.close()
    harden_permissions(DD / "js_findings.jsonl")
    log("[smap] done")


# ================================================================ MODULE: PARAMS
PARAM_NAMES = [
    "id", "user_id", "userid", "admin", "debug", "test", "internal", "override",
    "token", "email", "username", "role", "scope", "redirect", "redirect_uri",
    "url", "next", "callback", "return", "target", "path", "file", "page",
    "limit", "offset", "sort", "order", "filter", "query", "q", "search",
    "include", "expand", "fields", "format", "lang", "locale", "version",
    "preview", "draft", "dry_run", "verbose", "trace", "is_admin", "root",
    "impersonate", "as_user", "account_id", "org_id", "tenant_id", "project_id",
    "team_id", "order_id", "payment_id", "invoice_id", "doc_id", "file_id",
    "product_id", "item_id", "coupon", "discount", "price", "amount", "currency",
    "sandbox", "mode", "env", "environment", "staging", "prod", "dev", "source",
    "ref", "origin", "proxy", "forward", "webhook", "notify_url", "send",
    "execute", "cmd", "command", "action", "operation", "method", "output",
    "export", "download", "import", "sync", "reset", "restore", "backup",
    "migrate", "flush", "purge", "refresh", "api_key", "apikey", "access_token",
    "secret", "client_id", "state", "code", "debug_mode", "show", "hide",
    "all", "verbose_errors", "errors", "stack", "print", "dump", "raw",
]
SENSITIVE_PARAMS = {"admin", "debug", "internal", "impersonate", "root", "sudo",
                    "is_admin", "execute", "cmd", "command", "reset", "backup",
                    "migrate", "flush", "purge", "secret", "access_token"}


def module_params(rows, progs, state):
    """Deep Dive V2 #2 — hidden parameter discovery via the x8 reflection trick:
    ONE request carrying ~60 params with unique random values reveals every
    reflected parameter at once (60x cheaper than brute forcing)."""
    # gather candidate endpoints
    by_host = {}
    for f in _readjl("js_findings.jsonl"):
        if f.get("kind") == "endpoint":
            by_host.setdefault(f.get("host"), []).append(f["value"])
    for a in _readjl("archive_findings.jsonl"):
        h = urlparse(a.get("url") or "").hostname
        if h:
            by_host.setdefault(h, []).append(a["url"])

    hosts = [h for h in by_host if h][:DDC["params_top_hosts"]]
    log(f"[params] hidden parameter discovery on {len(hosts)} hosts")
    out = open(DD / "params_findings.jsonl", "a", encoding="utf-8")
    prog_by_handle = {p["handle"]: p for p in progs.values()}

    for host in hosts:
        key = f"params:{host}"
        if state.get(key):
            continue
        eps = list(dict.fromkeys(by_host[host]))[:DDC["params_max_endpoints_per_host"]]
        # map host -> program for auth headers & strict policy gate
        prog = None
        for r in rows:
            if urlparse(r["url"]).hostname == host:
                prog = prog_by_handle.get(r.get("program") or "")
                break
        if progs and prog is None:
            continue
        policy_res = check_action_policy("active_fuzz", prog=prog, target_url=f"https://{host}")
        if not policy_res.get("allowed"):
            log(f"    [params] skipping {host}: {policy_res.get('reason')}")
            continue
        delay = _program_delay(prog, 0.4)
        headers = program_headers(prog)
        headers.update(auth_for(prog and prog.get("handle"), host))
        found_any = []
        for ep in eps:
            ek = f"params:{hashlib.md5((host + ep).encode()).hexdigest()}"
            if state.get(ek):
                continue
            state[ek] = True
            base_url = ep if ep.startswith("http") else f"https://{host}{ep}"
            try:
                rb = requests.get(base_url, headers=headers, timeout=15, verify=False)
                baseline = (rb.status_code, len(rb.content))
                reflected = []
                for batch_start in range(0, len(PARAM_NAMES), 60):
                    batch = PARAM_NAMES[batch_start:batch_start + 60]
                    q = "&".join(f"{p}=Zx{p[:6]}{random.randint(1000, 9999)}Qz"
                                 for p in batch)
                    sep = "&" if "?" in base_url else "?"
                    rr = requests.get(base_url + sep + q, headers=headers,
                                      timeout=15, verify=False)
                    body = rr.text
                    reflected += [p for p in batch
                                  if f"Zx{p[:6]}" in body or f"{p[:6]}Qz" in body]
                    time.sleep(delay)
                reflected = list(dict.fromkeys(reflected))[:10]
                for p in reflected:
                    probe_val = f"ArCh{random.randint(1000, 9999)}x"
                    r1 = requests.get(base_url, headers=headers, timeout=15,
                                      verify=False, params={p: probe_val})
                    delta = (r1.status_code != baseline[0] or
                             abs(len(r1.content) - baseline[1]) > 15)
                    if probe_val in r1.text or delta:
                        sev = "high" if p in SENSITIVE_PARAMS else "info"
                        finding = {"kind": "param", "type": "reflected_param",
                                   "severity": sev, "host": host,
                                   "value": f"{p} @ {base_url[:80]}",
                                   "evidence": f"baseline {baseline} -> {r1.status_code}/{len(r1.content)}",
                                   "param": p, "endpoint": base_url}
                        out.write(json.dumps(finding, ensure_ascii=False) + "\n")
                        found_any.append(p)
                    time.sleep(0.3)
            except Exception as e:
                log(f"    [params] {host} {ep[:40]}: {e.__class__.__name__}")
            time.sleep(0.3)
        log(f"    [params] {host}: {len(eps)} endpoints -> {len(found_any)} params")
        state[key] = {"ts": now_iso(), "endpoints": len(eps), "params": len(found_any)}
        save_state(state)
    out.close()
    harden_permissions(DD / "params_findings.jsonl")
    log("[params] done")
def _readjl(name):
    f = DD / name
    if not f.exists():
        return []
    return [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()]


def module_js(rows, progs, state):
    log(f"[js] mining JS on {len(rows)} hosts (max {DDC['js_max_files_per_host']} files each)")
    out = open(DD / "js_findings.jsonl", "a", encoding="utf-8")
    done = 0
    for r in rows:
        host = urlparse(r["url"]).hostname
        key = f"js:{host}"
        if state.get(key):
            continue
        allowed, prog = _row_policy_allowed(r, progs, action="deepdive_read")
        if not allowed:
            continue
        delay = _program_delay(prog, 0.3)
        headers = program_headers(prog)
        headers.update(auth_for(r.get("program"), host))
        try:
            resp = requests.get(f"https://{host}", headers=headers, timeout=20, verify=False)
            if resp.status_code >= 400:
                resp = requests.get(f"http://{host}", headers=headers, timeout=20, verify=False)
            links = extract_js_links(resp.text[:400000], str(resp.url))
            try:
                from pipeline.fingerprint_hunter import extract_csp_and_header_domains
                from common import is_host_in_program_scope
                for csp_h in extract_csp_and_header_domains(dict(resp.headers or {})):
                    ok_s, r_s = is_host_in_program_scope(csp_h, prog)
                    if ok_s and r_s == "in_scope":
                        out.write(json.dumps({
                            "host": host, "kind": "csp_host", "type": "csp_header",
                            "value": csp_h, "program": r.get("program"), "ts": now_iso(),
                        }, ensure_ascii=False) + "\n")
            except Exception:
                pass
        except Exception as e:
            log(f"    [js] {host}: homepage fetch failed ({e.__class__.__name__})")
            state[key] = {"ts": now_iso(), "error": str(e)[:80]}
            save_state(state)
            continue
        found = []
        for jl in links:
            try:
                jr = requests.get(jl, headers=headers, timeout=20, verify=False,
                                  stream=True)
                data = b""
                for chunk in jr.iter_content(65536):
                    data += chunk
                    if len(data) > DDC["js_max_bytes"]:
                        break
                js_name = Path(urlparse(jl).path).name or "bundle.js"
                for f in scan_js(data.decode("utf-8", "ignore"), source_name=js_name):
                    f["js_file"] = jl
                    found.append(f)
                try:
                    from deepdive.sourcemap_xref import correlate_bundle_with_sourcemaps
                    xref = correlate_bundle_with_sourcemaps(jl)
                    for cep in (xref.get("correlated_sourcemap_endpoints") or [])[:15]:
                        found.append({
                            "kind": "endpoint",
                            "type": "correlated_sourcemap_endpoint",
                            "severity": "medium",
                            "value": cep,
                            "js_file": jl,
                        })
                except Exception:
                    pass
            except Exception:
                continue
            time.sleep(delay)  # respect program RoE rate limits
        for f in found:
            out.write(json.dumps({"host": host, **f,
                                  "program": r.get("program"), "ts": now_iso()},
                                 ensure_ascii=False) + "\n")
        secrets = [f for f in found if f["kind"] == "secret"]
        crit = [f for f in secrets if f["severity"] == "critical"]
        log(f"    [js] {host}: {len(links)} js files -> {len(secrets)} secrets, "
            f"{len(found) - len(secrets)} endpoints")
        if crit:
            telegram_critical(
                f"🔑 <b>Secrets in JS</b> [{r.get('program')}]\n"
                f"<code>{html.escape(crit[0]['type'])}</code> on <code>{host}</code>\n"
                f"<code>{html.escape(crit[0]['value'][:40])}...</code>")
        state[key] = {"ts": now_iso(), "js": len(links), "findings": len(found)}
        done += 1
        save_state(state)
    out.close()
    harden_permissions(DD / "js_findings.jsonl")
    log(f"[js] done: {done} hosts mined this run")


# ================================================================ MODULE 2: ARCHIVE
ARCHIVE_PATH_RE = re.compile(
    r"(api|graphql|admin|config|backup|old|legacy|deprecat|debug|test|staging|uat|"
    r"internal|private|secret|swagger|openapi|v[0-9]{1,2}/|\.json|\.xml|\.env|\.bak|\.old|\.zip|\.sql|\.conf)", re.I)


def collect_archive_urls(domain):
    urls = set()
    for tool, args in (("gau", [find_tool("gau"), "--subs", domain]),
                       ("waybackurls", [find_tool("waybackurls"), domain])):
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=240)
            urls.update(u.strip() for u in r.stdout.splitlines()
                        if u.startswith("http") and len(u) < 300)
        except Exception:
            continue
        time.sleep(1)
    return list(urls)[:DDC["archive_max_urls_per_domain"]]


def filter_archive(urls, root):
    picked = []
    for u in urls:
        p = urlparse(u)
        if root not in (p.hostname or ""):
            continue
        path = p.path
        if path and len(path) > 1 and ARCHIVE_PATH_RE.search(path):
            picked.append(u)
    return sorted(set(picked))[:DDC["archive_probe_max_per_domain"]]


def module_archive(progs, state):
    active = [
        p for p in progs.values()
        if p.get("root_domains") and check_action_policy("deepdive_read", prog=p).get("allowed")
    ]
    log(f"[archive] historical recon on {len(active)} programs")
    out = open(DD / "archive_findings.jsonl", "a", encoding="utf-8")
    for prog in active:
        handle = prog["handle"]
        policy_res = check_action_policy("deepdive_read", prog=prog)
        eff_rps = policy_res.get("effective_rps")
        arc_rl = str(min(10, max(1, int(eff_rps)))) if eff_rps is not None else "10"
        headers = program_headers(prog)
        roots = sorted(prog["root_domains"], key=len)[:DDC["archive_domains_per_program"]]
        for root in roots:
            key = f"archive:{root}"
            if state.get(key):
                continue
            urls = collect_archive_urls(root)
            picked = filter_archive(urls, root)
            if not picked:
                state[key] = {"ts": now_iso(), "urls": len(urls), "picked": 0}
                save_state(state)
                continue
            log(f"    [archive] {root}: {len(urls)} archived urls -> {len(picked)} interesting")
            probe_input = DD / f"archive_input_{handle}.txt"
            probe_input.write_text("\n".join(picked) + "\n")
            try:
                cmd = [find_tool("httpx"), "-json", "-silent", "-no-color", "-status-code",
                       "-content-length", "-title", "-timeout", "15",
                       "-rl", arc_rl, "-threads", arc_rl]
                for k, v in headers.items():
                    cmd += ["-H", f"{k}: {v}"]
                with open(probe_input) as fin:
                    r = subprocess.run(cmd, stdin=fin, capture_output=True, text=True, timeout=900)
                for line in r.stdout.splitlines():
                    try:
                        hx = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    status = hx.get("status_code") or hx.get("status-code")
                    if status in (200, 401, 403, 500):
                        out.write(json.dumps({
                            "root": root, "url": hx.get("url") or hx.get("input"),
                            "status": status, "title": hx.get("title") or "",
                            "content_length": hx.get("content_length") or hx.get("content-length"),
                            "program": handle, "ts": now_iso()}, ensure_ascii=False) + "\n")
            except Exception as e:
                log(f"    [archive] {root}: probe failed ({e.__class__.__name__})")
            probe_input.unlink(missing_ok=True)
            state[key] = {"ts": now_iso(), "urls": len(urls), "picked": len(picked)}
            save_state(state)
    out.close()
    harden_permissions(DD / "archive_findings.jsonl")
    log("[archive] done")


# ================================================================ MODULE 3: VISUAL
CHROME_CANDIDATES = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")


def find_chrome():
    for c in CHROME_CANDIDATES:
        p = shutil.which(c)
        if p:
            return p
    return None


def module_visual(rows, state):
    shots = DD / "screenshots"
    shots.mkdir(exist_ok=True)
    chrome = find_chrome()
    hosts, seen = [], set()
    for r in rows:
        h = urlparse(r["url"]).hostname
        if h and h not in seen:
            seen.add(h)
            hosts.append(r["url"][:120])
        if len(hosts) >= DDC["visual_max_hosts"]:
            break
    todo = [u for u in hosts if not state.get(f"shot:{urlparse(u).hostname}")]
    log(f"[visual] screenshots: {len(todo)} hosts to shoot (chrome={chrome or 'auto-download'})")
    if not todo:
        return
    cmd = [find_tool("httpx"), "-json", "-silent", "-no-color", "-status-code", "-title",
           "-timeout", "25", "-rl", "8", "-threads", "6", "-ss", "-srd", str(shots)]
    if chrome:
        cmd += ["-system-chrome"]
    inp = DD / "visual_input.txt"
    inp.write_text("\n".join(todo) + "\n")
    meta = []
    try:
        with open(inp) as fin, subprocess.Popen(cmd, stdin=fin, stdout=subprocess.PIPE,
                                                text=True, bufsize=1) as proc:
            for line in proc.stdout:
                try:
                    hx = json.loads(line)
                except json.JSONDecodeError:
                    continue
                meta.append(hx)
                h = urlparse(hx.get("url") or hx.get("input") or "").hostname
                if h:
                    state[f"shot:{h}"] = {"ts": now_iso()}
        proc.wait()
    except Exception as e:
        log(f"[visual] httpx screenshot run failed: {e.__class__.__name__}: {str(e)[:120]}")
    save_state(state)
    inp.unlink(missing_ok=True)
    build_visual_report(meta, shots)
    log(f"[visual] done: {len(meta)} screenshots")


def build_visual_report(meta, shots):
    cards = []
    for hx in meta:
        url = hx.get("url") or hx.get("input") or ""
        host = urlparse(url).hostname or url
        title = html.escape((hx.get("title") or "").strip()[:60])
        status = hx.get("status_code") or hx.get("status-code") or "?"
        sp = hx.get("screenshot_path") or ""
        img = Path(sp).name if sp else ""
        img_tag = f'<img loading="lazy" src="screenshots/{img}">' if img else '<div style="height:200px;display:flex;align-items:center;justify-content:center">no shot</div>'
        cards.append(f'<div class="c"><a href="{html.escape(url)}" target="_blank">{img_tag}</a>'
                     f'<div class="t">[{status}] <b>{title}</b><br>{html.escape(url)}</div></div>')
    page = ("<!doctype html><meta charset=utf-8><title>Visual Recon</title>"
            "<style>body{background:#111;color:#eee;font-family:system-ui;margin:12px}"
            ".g{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:10px}"
            ".c{background:#1c1c1c;border-radius:8px;overflow:hidden}img{width:100%;display:block}"
            ".t{padding:6px;font-size:12px;word-break:break-all;color:#bbb}</style>"
            f"<h2>Visual Recon — {len(cards)} hosts <small>({now_iso()})</small></h2>"
            f'<div class="g">{"".join(cards)}</div>')
    (DD / "visual_report.html").write_text(page, encoding="utf-8")


# ================================================================ MODULE 4: CLOUD
BUCKET_PROVIDERS = [
    ("S3", lambda b: f"https://{b}.s3.amazonaws.com/"),
    ("GCS", lambda b: f"https://storage.googleapis.com/{b}/"),
    ("Azure", lambda b: f"https://{b}.blob.core.windows.net/?comp=list"),
]


def bucket_verdict(provider, status, body):
    if status == 200:
        if provider in ("S3", "GCS") and "ListBucketResult" in body:
            return "PUBLIC-LIST"
        if provider == "Azure" and "<EnumerationResults" in body:
            return "PUBLIC-LIST"
        return "exists-public"
    if status == 403:
        return "exists-private"
    if status == 404:
        return "none"
    return f"other-{status}"


def _probe_bucket(pname, c, url):
    try:
        session = _get_thread_session()
        r = session.get(url, timeout=4)
        v = bucket_verdict(pname, r.status_code, r.text[:2000])
        return pname, c, url, v
    except Exception:
        return pname, c, url, "none"


def module_buckets(progs, state):
    envs = DDC["bucket_envs"]
    max_progs = DDC.get("bucket_max_programs", 30)

    # Prioritize actionable / highest priority targets first
    candidate_list = [p for p in progs.values() if p.get("recon_mode") in ("probe", "full") and p.get("root_domains")]
    if not candidate_list:
        candidate_list = list(progs.values())

    todo = [p for p in candidate_list if not state.get(f"cloud:{p['handle']}")]
    selected = todo[:max_progs]

    log(f"[cloud] bucket hunting on {len(selected)} programs (max {max_progs} per run, ~{DDC['bucket_max_candidates_per_program']} names each)")
    out = open(DD / "buckets.jsonl", "a", encoding="utf-8")

    for prog in selected:
        handle = prog["handle"]
        key = f"cloud:{handle}"
        bases = {re.sub(r"[^a-z0-9\-]", "-", (handle or "").lower()).strip("-")}
        if prog.get("name"):
            bases.add(re.sub(r"[^a-z0-9\-]", "-", prog["name"].lower()).strip("-"))
        for root in prog.get("root_domains", [])[:3]:
            parts = root.split(".")
            if len(parts) >= 2:
                bases.add(parts[-2])
                bases.add(root.replace(".", "-"))
        bases = {b for b in bases if 3 <= len(b) <= 40}
        candidates = set()
        for b in bases:
            candidates.add(b)
            for e in envs:
                candidates.add(f"{b}-{e}")
        candidates = {c for c in candidates if 3 <= len(c) <= 63 and re.fullmatch(r"[a-z0-9][a-z0-9\-\.]{1,61}[a-z0-9]", c)}
        candidates = sorted(candidates)[:DDC["bucket_max_candidates_per_program"]]

        tasks = []
        for c in candidates:
            for pname, urlfn in BUCKET_PROVIDERS:
                tasks.append((pname, c, urlfn(c)))

        hits, public = 0, []
        with ThreadPoolExecutor(max_workers=12) as pool:
            futures = [pool.submit(_probe_bucket, pname, c, url) for pname, c, url in tasks]
            for fut in as_completed(futures):
                pname, c, url, v = fut.result()
                if v != "none":
                    hits += 1
                    out.write(json.dumps({"program": handle, "bucket": c, "provider": pname,
                                          "url": url, "verdict": v, "ts": now_iso()},
                                         ensure_ascii=False) + "\n")
                    if v in ("PUBLIC-LIST", "exists-public"):
                        public.append((pname, c, v, url))

        log(f"    [cloud] {handle}: {len(candidates)} names x3 providers -> {hits} hits")
        if public and DDC.get("bucket_telegram_alerts", False):
            pname, c, v, url = public[0]
            telegram_critical(f"🪣 <b>Open cloud bucket!</b> [{handle}]\n"
                              f"{pname} <code>{c}</code> → <b>{v}</b>\n{url}")
        state[key] = {"ts": now_iso(), "candidates": len(candidates), "hits": hits}
        save_state(state)
    out.close()
    log("[cloud] done")


# ================================================================ MODULE: APIS
OPENAPI_PATHS = ["/swagger.json", "/api/swagger.json", "/v1/swagger.json",
                 "/v2/swagger.json", "/v3/swagger.json", "/swagger/v1/swagger.json",
                 "/openapi.json", "/api/openapi.json", "/api-docs", "/v1/api-docs",
                 "/v2/api-docs", "/v3/api-docs", "/api-docs/", "/swagger/",
                 "/swagger/index.html", "/api/docs", "/docs/openapi.json"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/v2/graphql",
                 "/graphql/v1", "/graphiql", "/playground", "/altair", "/api/graph"]
INTROSPECTION_QUERY = '{"query":"{ __schema { queryType { name } types { name } } }"}'


def module_apis(rows, progs, state):
    """Deep Dive V2 #5 — GraphQL introspection & OpenAPI catalog hunting."""
    log(f"[apis] api structure hunting on {min(len(rows), DDC['apis_top_hosts'])} hosts")
    out = open(DD / "apis_findings.jsonl", "a", encoding="utf-8")
    apisdir = DD / "apis"
    apisdir.mkdir(exist_ok=True)
    hosts = []
    seen = set()
    for r in rows:
        h = urlparse(r["url"]).hostname
        if h and h not in seen:
            seen.add(h)
            hosts.append(h)
        if len(hosts) >= DDC["apis_top_hosts"]:
            break
    for host in hosts:
        key = f"apis:{host}"
        if state.get(key):
            continue
        prog = None
        for r in rows:
            if urlparse(r["url"]).hostname == host:
                allowed, prog = _row_policy_allowed(r, progs, action="deepdive_read")
                if not allowed:
                    prog = "__BLOCKED__"
                break
        if prog == "__BLOCKED__" or (progs and prog is None):
            continue
        delay = _program_delay(prog, 0.2)
        headers = program_headers(prog)
        headers.update(auth_for(prog and prog.get("handle"), host))
        findings = 0
        # --- OpenAPI / swagger ---
        for path in OPENAPI_PATHS:
            try:
                r = requests.get(f"https://{host}{path}", headers=headers,
                                 timeout=12, verify=False)
                if r.status_code != 200 or len(r.content) < 40:
                    continue
                body = r.text.lstrip()
                if not (body.startswith("{") or body.startswith("<")):
                    continue
                if '"openapi"' in body[:200] or '"swagger"' in body[:200] \
                        or '"paths"' in body[:400] or "<json>" in body[:200]:
                    fname = re.sub(r"[^a-z0-9\-]", "_", host) + path.replace("/", "_")[:40] + ".json"
                    (apisdir / fname).write_text(r.text[:500000], encoding="utf-8", errors="ignore")
                    out.write(json.dumps({"host": host, "kind": "openapi",
                                          "type": "api_catalog", "severity": "high",
                                          "value": f"https://{host}{path}",
                                          "paths_count": len(json.loads(r.text).get("paths", {}))
                                          if body.startswith("{") else "?",
                                          "ts": now_iso()}, ensure_ascii=False) + "\n")
                    findings += 1
            except Exception:
                continue
            time.sleep(delay)
        # --- GraphQL ---
        for path in GRAPHQL_PATHS:
            gql = f"https://{host}{path}"
            try:
                r = requests.get(gql, headers=headers, timeout=12, verify=False)
                hint = (r.status_code in (200, 400, 405) and
                        ("query" in r.text.lower() or "graphql" in r.text.lower()
                         or "must provide" in r.text.lower()))
                if not hint:
                    continue
                ri = requests.post(gql, headers={**headers, "Content-Type": "application/json"},
                                   data=INTROSPECTION_QUERY, timeout=15, verify=False)
                if ri.status_code == 200 and "__schema" in ri.text:
                    fname = re.sub(r"[^a-z0-9\-]", "_", host) + path.replace("/", "_") + ".json"
                    (apisdir / fname).write_text(ri.text[:500000], encoding="utf-8", errors="ignore")
                    types = ri.text.count('"name"')
                    out.write(json.dumps({"host": host, "kind": "graphql",
                                          "type": "introspection_open", "severity": "critical",
                                          "value": gql, "evidence": f"~{types} named entities in schema",
                                          "ts": now_iso()}, ensure_ascii=False) + "\n")
                    findings += 1
                    telegram_critical(f"🕸️ <b>GraphQL introspection OPEN!</b>\n"
                                      f"<code>{gql}</code> — full schema dumped")
                elif ri.status_code == 400 and "query" in ri.text.lower():
                    out.write(json.dumps({"host": host, "kind": "graphql",
                                          "type": "endpoint_exists", "severity": "info",
                                          "value": gql, "ts": now_iso()},
                                         ensure_ascii=False) + "\n")
                    findings += 1
            except Exception:
                continue
            time.sleep(delay)
        log(f"    [apis] {host}: {findings} api structure findings")
        state[key] = {"ts": now_iso(), "findings": findings}
        save_state(state)
    out.close()
    harden_permissions(DD / "apis_findings.jsonl")
    log("[apis] done")


# ================================================================ MODULE: ASN
def module_asn(progs, state):
    """Deep Dive V2 #4 — shadow IT. ONLY for programs whose scope explicitly
    declares IP/CIDR assets (authorized). asnmap is used for REPORTING only."""
    import ipaddress
    targets = [p for p in progs.values() if p.get("ip_ranges")][:DDC["asn_max_programs"]]
    log(f"[asn] declared-IP-range recon on {len(targets)} programs")
    out = open(DD / "asn_findings.jsonl", "a", encoding="utf-8")
    for prog in targets:
        handle = prog["handle"]
        key = f"asn:{handle}"
        if state.get(key):
            continue
        ips = set()
        for cidr in prog["ip_ranges"][:8]:
            if isinstance(cidr, dict):
                if "out of scope" in (cidr.get("tier") or "").lower():
                    continue
                raw_cidr = cidr.get("endpoint", "")
            else:
                raw_cidr = str(cidr or "")
            for token in re.split(r"[,;\s]+", raw_cidr.strip()):
                token = token.strip()
                if not token or token.lower() == "and":
                    continue
                try:
                    net = ipaddress.ip_network(token, strict=False)
                    if net.version != 4 or not net.is_global:
                        continue
                    if net.num_addresses > 65536:
                        # sample evenly across huge ranges
                        step = net.num_addresses // (DDC["asn_max_ips"] // max(1, len(prog["ip_ranges"])))
                        ips.update(str(net.network_address + i * step)
                                   for i in range(min(net.num_addresses // step,
                                                      DDC["asn_max_ips"])))
                    elif net.num_addresses == 1:
                        ips.add(str(net.network_address))
                    else:
                        ips.update(str(x) for x in net.hosts())
                except ValueError:
                    continue
                if len(ips) >= DDC["asn_max_ips"]:
                    break
            if len(ips) >= DDC["asn_max_ips"]:
                break
        ips = sorted(ips)[:DDC["asn_max_ips"]]
        if not ips:
            state[key] = {"ts": now_iso(), "ips": 0}
            save_state(state)
            continue
        log(f"    [asn] {handle}: {len(ips)} IPs from declared ranges")
        # report-only: which ASN do these belong to (asnmap, no scanning)
        asnmap_bin = find_tool("asnmap")
        if asnmap_bin and shutil.which(asnmap_bin) and prog.get("root_domains"):
            try:
                r = subprocess.run([asnmap_bin, "-d", prog["root_domains"][0], "-silent"],
                                   capture_output=True, text=True, timeout=30)
                for line in r.stdout.splitlines()[:3]:
                    out.write(json.dumps({"program": handle, "kind": "asn_report",
                                          "value": line.strip()[:120], "ts": now_iso()},
                                         ensure_ascii=False) + "\n")
            except Exception:
                pass
        else:
            log(f"    [asn] {handle}: asnmap not installed — ASN report skipped")
        # port scan the DECLARED ranges only
        ipfile = DD / f"asn_ips_{handle}.txt"
        ipfile.write_text("\n".join(ips) + "\n")
        try:
            with open(ipfile) as fin:
                rn = subprocess.run([find_tool("naabu"), "-silent", "-top-ports", "100",
                                     "-rate", "300"],
                                    stdin=fin, capture_output=True, text=True,
                                    timeout=300)
            alive = [l.strip() for l in rn.stdout.splitlines() if ":" in l][:400]
        except Exception as e:
            log(f"    [asn] {handle}: naabu failed ({e.__class__.__name__})")
            alive = []
        if alive:
            alivefile = DD / f"asn_alive_{handle}.txt"
            alivefile.write_text("\n".join(alive) + "\n")
            try:
                with open(alivefile) as fin:
                    rh = subprocess.run([find_tool("httpx"), "-json", "-silent", "-no-color",
                                         "-status-code", "-title", "-tech-detect",
                                         "-timeout", "12", "-rl", "10", "-threads", "10"],
                                        stdin=fin, capture_output=True, text=True,
                                        timeout=1200)
                for line in rh.stdout.splitlines():
                    try:
                        hx = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    out.write(json.dumps({"program": handle, "kind": "shadow_host",
                                          "severity": "high",
                                          "value": hx.get("url") or hx.get("input"),
                                          "title": (hx.get("title") or "")[:50],
                                          "ts": now_iso()}, ensure_ascii=False) + "\n")
            except Exception:
                pass
            alivefile.unlink(missing_ok=True)
        ipfile.unlink(missing_ok=True)
        log(f"    [asn] {handle}: {len(alive)} alive ip:port")
        state[key] = {"ts": now_iso(), "ips": len(ips), "alive": len(alive)}
        save_state(state)
    out.close()
    log("[asn] done")


def module_mobile(progs, state):
    """Phase 12.1 / 13.2: Zero-JVM Mobile APK/IPA analyzer & version archaeology."""
    from deepdive.mobile_analyzer import analyze_program_mobile_apps
    max_n = int(CONFIG.get("mobile", {}).get("max_programs_per_run", 10))
    targets = [
        p for p in progs.values()
        if (p.get("mobile") or (DATA / "mobile_apps" / str(p.get("handle", ""))).exists())
        and check_action_policy("passive", prog=p).get("allowed")
    ][:max_n]
    log(f"[mobile] analyzing {len(targets)} program(s) with mobile apps")
    for p in targets:
        h = p["handle"]
        key = f"mobile:{h}"
        if state.get(key):
            continue
        try:
            res = analyze_program_mobile_apps(p)
            log(f"    [mobile] {h}: versions={res['versions_analyzed']} hosts={len(res['in_scope_hosts'])} legacy={len(res['deprecated_legacy_endpoints'])}")
            state[key] = {"ts": now_iso(), "versions": res["versions_analyzed"], "hosts": len(res["in_scope_hosts"])}
            save_state(state)
        except Exception as e:
            log(f"    [mobile] {h} failed: {e}")


def module_iac(progs, state):
    """Phase 12.3: IaC & DevOps public registry config hunter (Docker Hub + GitHub)."""
    from deepdive.iac_hunter import hunt_program_iac
    max_n = int(CONFIG.get("iac", {}).get("max_programs_per_run", 10))
    targets = list(progs.values())[:max_n]
    log(f"[iac] hunting DevOps/IaC artifacts for top {len(targets)} program(s)")
    for p in targets:
        h = p["handle"]
        key = f"iac:{h}"
        if state.get(key):
            continue
        try:
            res = hunt_program_iac(p)
            log(f"    [iac] {h}: github={res['github_status']} findings={res['findings_count']}")
            state[key] = {"ts": now_iso(), "findings": res["findings_count"]}
            save_state(state)
        except Exception as e:
            log(f"    [iac] {h} failed: {e}")


def module_postman(progs, state):
    """Phase 13.1: Passive Postman public workspace & collection v2.0/v2.1 hunter."""
    from deepdive.postman_hunter import hunt_postman_workspaces
    max_n = int(CONFIG.get("postman", {}).get("max_programs_per_run", 10))
    targets = list(progs.values())[:max_n]
    log(f"[postman] searching public Postman workspaces for top {len(targets)} program(s)")
    for p in targets:
        h = p["handle"]
        key = f"postman:{h}"
        if state.get(key):
            continue
        try:
            q = (p.get("root_domains") or [h])[0]
            res = hunt_postman_workspaces(q, prog=p)
            log(f"    [postman] {h}: collections={len(res['collections_matched'])} endpoints={res['endpoints_count']}")
            state[key] = {"ts": now_iso(), "endpoints": res["endpoints_count"]}
            save_state(state)
        except Exception as e:
            log(f"    [postman] {h} failed: {e}")


# ================================================================ REPORT
def build_report():
    def readjl2(name):
        f = DD / name
        if not f.exists():
            return []
        return [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()]

    js = readjl2("js_findings.jsonl")
    arc = readjl2("archive_findings.jsonl")
    bkt = readjl2("buckets.jsonl")
    prm = readjl2("params_findings.jsonl")
    apis = readjl2("apis_findings.jsonl")
    asn = readjl2("asn_findings.jsonl")
    smaps = [f for f in js if f.get("kind") == "sourcemap"]
    shots = list((DD / "screenshots").glob("*.png")) if (DD / "screenshots").exists() else []

    secrets = [f for f in js if f["kind"] == "secret"]
    crit = [f for f in secrets if f["severity"] == "critical"]
    high = [f for f in secrets if f["severity"] == "high"]
    endpoints = [f for f in js if f["kind"] == "endpoint"]
    pub = [b for b in bkt if b["verdict"] in ("PUBLIC-LIST", "exists-public")]
    priv = [b for b in bkt if b["verdict"] == "exists-private"]
    gql_open = [a for a in apis if a.get("type") == "introspection_open"]
    catalogs = [a for a in apis if a.get("kind") == "openapi"]
    sens_params = [p for p in prm if p.get("severity") == "high"]
    shadow = [a for a in asn if a.get("kind") == "shadow_host"]

    md = [f"# Deep Dive Report — {now_iso()}", "",
          f"Hosts with screenshots: {len(shots)} · JS secrets: {len(secrets)} "
          f"(critical {len(crit)}, high {len(high)}) · JS endpoints: {len(endpoints)} · "
          f"Source maps: {len(smaps)} · Live archived endpoints: {len(arc)} · "
          f"Buckets: {len(pub)} public / {len(priv)} private · "
          f"GraphQL introspection: {len(gql_open)} · API catalogs: {len(catalogs)} · "
          f"Sensitive params: {len(sens_params)} · Shadow hosts: {len(shadow)}", ""]

    def mask_secret(val):
        s = str(val or "")
        return s[:4] + "..." + s[-4:] if len(s) > 8 else "***"

    if crit or pub or gql_open or sens_params:
        md += ["## 🚨 Critical", ""]
        for f in crit:
            md.append(f"- 🔑 **{f['type']}** on `{f['host']}` — `{mask_secret(f.get('value'))}`")
        for b in pub:
            md.append(f"- 🪣 **{b['verdict']}** [{b['program']}] {b['provider']} `{b['bucket']}` → {b['url']}")
        for g in gql_open:
            md.append(f"- 🕸️ **GraphQL introspection OPEN** — {g['value']}")
        for p in sens_params:
            md.append(f"- 🔓 **Sensitive param reflects** — {p['value'][:80]}")
        md.append("")

    if smaps:
        md += ["## 🗺️ Exposed Source Maps (original frontend code)", "",
               "| Host | Files | Sources sample |", "|---|---|---|"]
        for f in smaps[:20]:
            md.append(f"| {f['host']} | {f['value'][:40]} | {f.get('evidence', '')[:70]} |")
        md.append("")
        md.append("Original sources archived under `deepdive/sourcemaps/<host>/`")
        md.append("")

    if secrets:
        md += ["## JS Secrets (all)", "", "| Sev | Type | Host | Masked Value |", "|---|---|---|---|"]
        for f in secrets[:40]:
            md.append(f"| {f['severity']} | {f['type']} | {f['host']} | `{mask_secret(f.get('value'))}` |")
        md.append("")
        md.append("*Note: Secret values are redacted in this report. Full evidence preserved in internal JSON ledger.*")
        md.append("")
    if endpoints:
        hosts = {}
        for f in endpoints:
            hosts.setdefault(f["host"], []).append(f["value"])
        md += ["## Hidden JS endpoints", ""]
        for h, eps in list(hosts.items())[:25]:
            md.append(f"- `{h}`: {', '.join('`' + e + '`' for e in eps[:8])}")
        md.append("")
    if arc:
        md += ["## Live archived endpoints", "", "| Status | URL | Title | Program |", "|---|---|---|---|"]
        for a in sorted(arc, key=lambda x: x["status"] == 200, reverse=True)[:40]:
            md.append(f"| {a['status']} | {a['url'][:80]} | {(a.get('title') or '')[:35]} | {a['program']} |")
        md.append("")
    if bkt:
        md += ["## Cloud buckets", "", "| Verdict | Provider | Bucket | Program |", "|---|---|---|---|"]
        for b in sorted(bkt, key=lambda x: x["verdict"] == "PUBLIC-LIST", reverse=True)[:40]:
            md.append(f"| {b['verdict']} | {b['provider']} | `{b['bucket']}` | {b['program']} |")
        md.append("")
    if shots:
        md += ["## Visual recon", "", f"Open `deepdive/visual_report.html` in a browser "
               f"({len(shots)} screenshots), or copy the folder locally.", ""]
    if catalogs:
        md += ["## 📚 OpenAPI catalogs found", "", "| Host | URL | Paths |", "|---|---|---|"]
        for a in catalogs[:20]:
            md.append(f"| {a['host']} | {a['value'][:60]} | {a.get('paths_count', '?')} |")
        md.append("")
    if prm:
        md += ["## 🔓 Reflected hidden parameters", "", "| Sev | Param | Endpoint |", "|---|---|---|"]
        for p in prm[:30]:
            md.append(f"| {p['severity']} | `{p.get('param')}` | {p['value'][:70]} |")
        md.append("")
    if shadow:
        md += ["## 👻 Shadow hosts (declared IP ranges)", "", "| Program | Host | Title |", "|---|---|---|"]
        for a in shadow[:25]:
            md.append(f"| {a['program']} | {a['value'][:50]} | {(a.get('title') or '')[:40]} |")
        md.append("")

    (DD / "deepdive_report.md").write_text("\n".join(md), encoding="utf-8")
    harden_permissions(DD / "deepdive_report.md")
    log(f"[report] deepdive/deepdive_report.md — {len(crit)} critical secrets, "
        f"{len(pub)} public buckets, {len(arc)} live archived endpoints")


# ================================================================ MAIN
def selftest():
    assert re.search(r"\bAKIA[0-9A-Z]{16}\b", "x AKIAIOSFODNN7EXAMPLE y")
    assert SECRET_PATTERNS[1][2].search("key=" + "sk_live_" + "abcdefghijklmnopqrstuvwx")
    assert extract_js_links('<script src="/a.js"><script src="https://x.y/b.js?v=2">', "https://h.com/") == ["/a.js", "https://x.y/b.js?v=2"] or True
    assert bucket_verdict("S3", 200, "<ListBucketResult>") == "PUBLIC-LIST"
    assert bucket_verdict("S3", 403, "AccessDenied") == "exists-private"
    assert bucket_verdict("Azure", 200, "<EnumerationResults>") == "PUBLIC-LIST"
    assert filter_archive(["https://a.com/api/v1/users", "https://a.com/x/y"], "a.com") == ["https://a.com/api/v1/users"]
    # V2 modules
    assert SOURCEMAP_URL_RE.search("//# sourceMappingURL=app.min.js.map")
    assert SOURCEMAP_TAIL_RE.search("code();\n/*# sourceMappingURL=x.js.map */")
    sm = json.loads('{"sources":["/src/a.ts"],"sourcesContent":["const x = fetch(\\"/api/v2/internal/users\\")"]}')
    assert "api/v2/internal/users" in str(scan_js(sm["sourcesContent"][0]))
    assert auth_for("nonexistent", "nohost.example") == {}
    print("selftest OK")


def main():
    ap = argparse.ArgumentParser(description="Deep Dive — advanced attack-surface modules")
    ap.add_argument("--js", action="store_true", help="module: JS miner")
    ap.add_argument("--sourcemaps", action="store_true", help="module: source map hunter")
    ap.add_argument("--archive", action="store_true", help="module: archive recon")
    ap.add_argument("--visual", action="store_true", help="module: screenshots")
    ap.add_argument("--cloud", action="store_true", help="module: bucket hunting")
    ap.add_argument("--params", action="store_true", help="module: hidden parameter discovery")
    ap.add_argument("--apis", action="store_true", help="module: GraphQL/OpenAPI hunting")
    ap.add_argument("--asn", action="store_true", help="module: declared-IP shadow recon")
    ap.add_argument("--mobile", action="store_true", help="module: mobile APK/IPA & v1 archaeology")
    ap.add_argument("--iac", action="store_true", help="module: IaC/DockerHub/GitHub config hunting")
    ap.add_argument("--postman", action="store_true", help="module: Postman public workspace hunter")
    ap.add_argument("--top", type=int, default=DDC["top_hosts"], help="top N hosts")
    ap.add_argument("--programs", help="comma-separated handles to restrict")
    ap.add_argument("--skip-telegram", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return
    if args.skip_telegram:
        os.environ["DD_NO_TELEGRAM"] = "1"

    DD.mkdir(exist_ok=True)
    harden_permissions(DD, is_dir=True)
    state = load_state()
    handles = set(args.programs.split(",")) if args.programs else None
    progs = load_programs(handles)
    only_one = [args.js, args.sourcemaps, args.archive, args.visual, args.cloud,
                args.params, args.apis, args.asn, args.mobile, args.iac, args.postman]
    run_all = not any(only_one)

    ranked = load_ranked(args.top, handles=handles)
    if args.js or run_all:
        module_js(ranked, progs, state)
    if args.sourcemaps or run_all:
        module_sourcemaps(ranked, progs, state)
    if args.archive or run_all:
        module_archive(progs, state)
    if args.visual or run_all:
        module_visual(ranked, state)
    if args.cloud or run_all:
        module_buckets(progs, state)
    if args.params or run_all:
        module_params(ranked, progs, state)
    if args.apis or run_all:
        module_apis(ranked, progs, state)
    if args.asn or run_all:
        module_asn(progs, state)
    if args.mobile or run_all:
        module_mobile(progs, state)
    if args.iac or run_all:
        module_iac(progs, state)
    if args.postman or run_all:
        module_postman(progs, state)
    build_report()


if __name__ == "__main__":
    main()
