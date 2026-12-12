"""
ArchRecon Agent Tools Registry (Phase 6 — Autonomous Agent Loop).

Defines the full set of tools available to the autonomous Agent Brain via Tool Calling.
Each tool is:
  - A bounded, non-destructive recon/probe action.
  - Described in a JSON schema that is sent to the LLM for tool selection.
  - Implemented as a Python callable that returns structured results.

Tool Categories:
  [NET]   Network & HTTP probing tools
  [DISC]  Discovery & enumeration tools
  [BRAIN] Hypothesis generation & cross-target intelligence
  [SYS]   Shell execution (restricted to whitelist)
"""

import os
import re
import json
import inspect
import subprocess
import shlex
import time
import uuid
import urllib.parse
from typing import Any, Dict, List, Optional
from pathlib import Path

import requests
import warnings

from ai.stealth_http import stealth_get, stealth_options, stealth_request

import common
from ai.sanitization import calculate_shannon_entropy
from ai.secret_scanner import scan_text_for_secrets

# Disable insecure HTTPS warnings for pentest probes
warnings.filterwarnings("ignore", message=".*InsecureRequestWarning.*")
warnings.filterwarnings("ignore", message=".*Unverified HTTPS request.*")
try:
    requests.packages.urllib3.disable_warnings()  # type: ignore
except (AttributeError, KeyError):
    pass

# ─────────────────────────────────────────────────────────────────────
# SHELL COMMAND WHITELIST
# ─────────────────────────────────────────────────────────────────────
# SHELL COMMAND WHITELIST (Strict read-only recon binaries only)
# ─────────────────────────────────────────────────────────────────────
ALLOWED_BINARIES = frozenset([
    "nmap",
    "ffuf", "nuclei", "httpx",
    "subfinder", "assetfinder", "findomain", "amass",
    "katana", "gospider", "hakrawler",
    "gobuster", "feroxbuster", "dirb",
    "nikto",
    "whois", "dig", "host", "nslookup",
    "wafw00f",
    "grep", "sort", "uniq", "head", "tail", "wc",
])

# Dangerous patterns: subshells, command chaining, file writing, script execution
BLOCKED_FLAG_PATTERNS = [
    # Shell metacharacters & command chaining / subshells / redirection
    r"[;&|`$<>(){}\r\n]",
    # File write and output redirection flags across tools
    r"(?:^|\s)(?:-o|-oA|-oX|-oN|-oG|-oD|--output|-w|--write-out|-f|--file-write)(?:\s|=|:|$)",
    # Execution & script flags (nmap scripts, eval, exec)
    r"(?:^|\s)(?:--script|--exec|-e|--eval|-c|--os-shell|--os-cmd|--os-pwn|--sql-shell)(?:\s|=|:|$)",
    # Sensitive file systems and shell interpreters
    r"(/etc/|/root/|/home/|/var/|/dev/|/proc/|~|powershell|cmd\.exe|\bsh\b|\bbash\b)",
    # Path traversal
    r"\.\.",
]
_BLOCKED_RE = re.compile("|".join(BLOCKED_FLAG_PATTERNS), re.I)


def _is_safe_command(cmd: str) -> tuple:
    if not cmd or not cmd.strip():
        return False, "Command is empty."
    if _BLOCKED_RE.search(cmd):
        return False, "Command contains prohibited characters, chaining operators, or dangerous flags."
    try:
        parts = shlex.split(cmd)
    except ValueError as e:
        return False, f"Shell parse error: {e}"
    if not parts:
        return False, "Parsed command has no arguments."
    binary = Path(parts[0]).name.lower()
    if binary.endswith(".exe"):
        binary = binary[:-4]
    if binary not in ALLOWED_BINARIES:
        return False, f"Binary '{binary}' is prohibited. Only approved read-only recon binaries allowed."
    return True, "ok"


# ─────────────────────────────────────────────────────────────────────
# TOOL IMPLEMENTATIONS
# ─────────────────────────────────────────────────────────────────────

_ACTIVE_SHELL_SCANNERS = {
    "ffuf", "feroxbuster", "nuclei", "sqlmap", "dalfox",
    "arjun", "paramspider", "xsser", "nikto", "gobuster",
    "masscan", "naabu", "rustscan",
}


def _extract_shell_binaries(command: str) -> List[str]:
    """Extract leading command binary basenames from shell command segments."""
    bins: List[str] = []
    for seg in re.split(r"[|;&\n]+", command or ""):
        parts = seg.strip().split()
        if not parts:
            continue
        idx = 0
        while idx < len(parts) and "=" in parts[idx] and not parts[idx].startswith("-"):
            idx += 1
        if idx < len(parts):
            bins.append(os.path.basename(parts[idx]).lower())
    return bins


def _enforce_tool_policy(
    tool_name: str,
    action: str,
    program_handle: Optional[str] = None,
    target_url: Optional[str] = None,
    base_delay_ms: int = 0,
):
    """Apply fail-closed RoE/scope gate and policy rate limits for agent tools."""
    check_fn = getattr(common, "check_action_policy", None)
    if not callable(check_fn):
        return True, None, base_delay_ms
    res = check_fn(action, program_handle=program_handle, target_url=target_url)
    if not res.get("allowed"):
        return False, {
            "tool": tool_name,
            "status": "policy_blocked",
            "reason": res.get("reason"),
            "error": f"Blocked by RoE/scope policy gate ({res.get('reason')}).",
        }, base_delay_ms
    eff_delay_ms = base_delay_ms
    eff_rps = res.get("effective_rps")
    if eff_rps:
        try:
            eff_delay_ms = max(base_delay_ms, int(round(1000.0 / float(eff_rps))))
        except (ValueError, TypeError, ZeroDivisionError):
            pass
    return True, None, eff_delay_ms


def run_shell_command(command: Any, timeout: int = 60, program_handle: Optional[str] = None) -> Dict[str, Any]:
    """[SYS] Execute a shell command with RoE active-scanner gating and rate pacing."""
    if isinstance(command, (list, tuple)):
        command = " ".join(str(c) for c in command)
    elif not isinstance(command, str):
        command = str(command or "")
    try:
        timeout = int(timeout)
    except (ValueError, TypeError):
        timeout = 60
    bins = _extract_shell_binaries(command)
    action = "active_fuzz" if any(b in _ACTIVE_SHELL_SCANNERS for b in bins) else "deepdive_read"
    ok, blocked, eff_delay_ms = _enforce_tool_policy(
        "run_shell_command", action, program_handle=program_handle
    )
    if not ok:
        return blocked
    if eff_delay_ms > 0:
        time.sleep(min(eff_delay_ms, 5000) / 1000.0)
    from ai.sandbox_executor import execute_command
    return execute_command(command, timeout=timeout)


def http_probe(url: str, method: str = "GET", headers: Optional[Dict] = None,
               body: Optional[str] = None, follow_redirects: bool = True,
               timeout: int = 15, program_handle: Optional[str] = None) -> Dict[str, Any]:
    """[NET] Make a controlled HTTP request to a target URL with RoE compliance."""
    if not url:
        return {"tool": "http_probe", "status": "error", "error": "URL parameter is required."}
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    ok, blocked, eff_delay_ms = _enforce_tool_policy(
        "http_probe", "httpx_probe", program_handle=program_handle, target_url=url
    )
    if not ok:
        return blocked
    if eff_delay_ms > 0:
        time.sleep(min(eff_delay_ms, 5000) / 1000.0)
    method = (method or "GET").upper()
    if isinstance(headers, str):
        try:
            headers = json.loads(headers)
        except Exception:
            headers = None
    if isinstance(follow_redirects, str):
        follow_redirects = follow_redirects.lower() in ("true", "1", "yes")
    try:
        timeout = int(timeout)
    except (ValueError, TypeError):
        timeout = 15
    try:
        host = urllib.parse.urlsplit(url).netloc.split(":")[0]
        auth_headers = common.auth_for(program_handle, host)
        req_headers = {"User-Agent": "ArchRecon-Agent/2026"}
        if auth_headers:
            req_headers.update(auth_headers)
        if headers and isinstance(headers, dict):
            req_headers.update(headers)
        resp = stealth_request(
            method, url, requests_fn=requests.request,
            headers=req_headers, data=body,
            allow_redirects=follow_redirects, verify=False, timeout=timeout,
        )
        return {
            "tool": "http_probe",
            "status": "ok",
            "url": url,
            "method": method,
            "status_code": resp.status_code,
            "response_headers": dict(resp.headers),
            "body_snippet": resp.text[:3000],
            "content_length": len(resp.content),
        }
    except Exception as e:
        return {"tool": "http_probe", "status": "error", "url": url, "error": str(e)}


def fuzz_parameters(base_url: str, param_names: Any,
                    wordlist: Optional[Any] = None, timeout: int = 10,
                    program_handle: Optional[str] = None, delay_ms: int = 50) -> Dict[str, Any]:
    """[DISC] Test parameters for IDOR, BOLA, injection, and access control bypass with safe merging and rate-limiting."""
    if not base_url:
        return {"tool": "fuzz_parameters", "status": "error", "error": "base_url is required."}
    if not base_url.startswith(("http://", "https://")):
        base_url = "https://" + base_url
    try:
        delay_ms = int(delay_ms)
    except (ValueError, TypeError):
        delay_ms = 50
    ok, blocked, delay_ms = _enforce_tool_policy(
        "fuzz_parameters",
        "active_fuzz",
        program_handle=program_handle,
        target_url=base_url,
        base_delay_ms=delay_ms,
    )
    if not ok:
        return blocked

    if isinstance(param_names, str):
        param_names = [p.strip() for p in param_names.split(",") if p.strip()]
    elif not isinstance(param_names, (list, tuple)):
        param_names = [str(param_names)] if param_names else []

    if isinstance(wordlist, str):
        wordlist = [w.strip() for w in wordlist.split(",") if w.strip()]
    elif wordlist is None:
        wordlist = ["0", "1", "2", "99", "100", "../etc/passwd", "admin", "true", "false",
                    "null", "undefined", "' OR 1=1--", "${7*7}", "{{7*7}}"]

    try:
        timeout = int(timeout)
    except (ValueError, TypeError):
        timeout = 10

    findings = []
    host = urllib.parse.urlsplit(base_url).netloc.split(":")[0]
    auth_headers = common.auth_for(program_handle, host)
    req_headers = {"User-Agent": "ArchRecon-Agent/2026"}
    if auth_headers:
        req_headers.update(auth_headers)

    parsed_base = urllib.parse.urlsplit(base_url)
    existing_query_params = dict(urllib.parse.parse_qsl(parsed_base.query, keep_blank_values=True))

    for param in param_names[:5]:
        for val in wordlist[:10]:
            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)

            merged_params = dict(existing_query_params)
            merged_params[param] = val
            new_query = urllib.parse.urlencode(merged_params)
            test_url = urllib.parse.urlunsplit((
                parsed_base.scheme,
                parsed_base.netloc,
                parsed_base.path,
                new_query,
                parsed_base.fragment
            ))

            try:
                r = stealth_get(test_url, requests_fn=requests.get, headers=req_headers,
                                verify=False, timeout=timeout)
                if r.status_code in (200, 201) and len(r.content) > 50:
                    findings.append({"url": test_url, "param": param, "value": val,
                                     "status": r.status_code, "size": len(r.content),
                                     "snippet": r.text[:200]})
            except Exception:
                pass
    return {
        "tool": "fuzz_parameters",
        "status": "ok",
        "base_url": base_url,
        "params_tested": param_names[:5],
        "interesting_responses": findings[:10],
        "total_interesting": len(findings),
    }


def enumerate_subdomains(domain: str, timeout: int = 45) -> Dict[str, Any]:
    """[DISC] Passively enumerate subdomains via subfinder."""
    clean_domain = str(domain or "").strip()
    if "://" in clean_domain:
        clean_domain = urllib.parse.urlsplit(clean_domain).netloc.split(":")[0]
    elif "/" in clean_domain:
        clean_domain = clean_domain.split("/")[0]

    try:
        timeout = int(timeout)
    except (ValueError, TypeError):
        timeout = 45

    import shutil as _shutil
    if not _shutil.which("subfinder"):
        return {"tool": "enumerate_subdomains", "status": "tool_missing", "domain": clean_domain}
    try:
        result = subprocess.run(["subfinder", "-d", clean_domain, "-silent", "-timeout", "30"],
                                capture_output=True, text=True, timeout=timeout)
        subs = [s.strip() for s in result.stdout.splitlines() if s.strip()]
        return {"tool": "enumerate_subdomains", "status": "ok", "domain": clean_domain,
                "subdomains": subs[:50], "count": len(subs)}
    except Exception as e:
        return {"tool": "enumerate_subdomains", "status": "error", "error": str(e)}


def check_cors_policy(url: str, timeout: int = 10, program_handle: Optional[str] = None) -> Dict[str, Any]:
    """[NET] Check for CORS misconfigurations via both OPTIONS and GET (origin reflection, localhost bypass, null, ACAC+data)."""
    if not url:
        return {"tool": "check_cors_policy", "status": "error", "error": "URL parameter is required."}
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    ok, blocked, eff_delay_ms = _enforce_tool_policy(
        "check_cors_policy", "httpx_probe", program_handle=program_handle, target_url=url
    )
    if not ok:
        return blocked
    if eff_delay_ms > 0:
        time.sleep(min(eff_delay_ms, 5000) / 1000.0)

    try:
        timeout = int(timeout)
    except (ValueError, TypeError):
        timeout = 10

    parsed = urllib.parse.urlsplit(url)
    host = parsed.netloc.split(":")[0]
    auth_headers = common.auth_for(program_handle, host)
    base_headers = {"User-Agent": "ArchRecon-Agent/2026"}
    if auth_headers:
        base_headers.update(auth_headers)

    rand_tag = uuid.uuid4().hex[:4]
    test_origins = [
        "https://evil.com",
        "null",
        f"https://attacker.{parsed.netloc}",
        f"http://localhost.{rand_tag}.attacker.invalid",
        f"https://{host}.attacker.invalid",
    ]
    vulns = []
    confirmed_get_impact = False

    def _eval_cors_response(resp: Any, origin: str, method: str) -> Optional[Dict[str, Any]]:
        hdrs = getattr(resp, "headers", None)
        if not isinstance(hdrs, dict) and not hasattr(hdrs, "get"):
            return None
        acao = hdrs.get("Access-Control-Allow-Origin", "") or hdrs.get("access-control-allow-origin", "")
        acac = hdrs.get("Access-Control-Allow-Credentials", "") or hdrs.get("access-control-allow-credentials", "")
        if not isinstance(acao, str):
            return None
        acac_str = acac if isinstance(acac, str) else ""
        if acao == origin or acao == "*":
            acac_true = acac_str.strip().lower() == "true"
            verdict = "VULNERABLE" if acac_true else "PERMISSIVE"
            body_text = getattr(resp, "text", "")
            has_data = (
                method == "GET"
                and getattr(resp, "status_code", 0) == 200
                and isinstance(body_text, str)
                and len(body_text.strip()) >= 20
                and acao != "*"
            )
            return {
                "method": method,
                "origin_sent": origin,
                "acao_received": acao,
                "allow_credentials": acac_str,
                "response_has_data": has_data,
                "verdict": verdict,
            }
        return None

    for origin in test_origins:
        req_headers = dict(base_headers)
        req_headers["Origin"] = origin

        for method, fn, sfn in (("OPTIONS", requests.options, stealth_options), ("GET", requests.get, stealth_get)):
            try:
                r = sfn(url, requests_fn=fn, headers=req_headers, verify=False, timeout=timeout)
                finding = _eval_cors_response(r, origin, method)
                if finding:
                    vulns.append(finding)
                    if finding["verdict"] == "VULNERABLE" and finding.get("response_has_data"):
                        confirmed_get_impact = True
            except Exception:
                pass

    return {
        "tool": "check_cors_policy",
        "status": "ok",
        "url": url,
        "tested_origins": test_origins,
        "vulnerabilities": vulns,
        "confirmed_get_impact": confirmed_get_impact,
        "verdict": "VULNERABLE" if any(v["verdict"] == "VULNERABLE" for v in vulns)
                   else ("PERMISSIVE" if vulns else "SAFE"),
    }


def analyze_javascript(url: str, timeout: int = 15, program_handle: Optional[str] = None) -> Dict[str, Any]:
    """[DISC] Extract endpoints, verified secrets (via SecretSieve + FP filters), and JWTs from JS/HTML."""
    if not url:
        return {"tool": "analyze_javascript", "status": "error", "error": "URL parameter is required."}
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    ok, blocked, eff_delay_ms = _enforce_tool_policy(
        "analyze_javascript", "deepdive_read", program_handle=program_handle, target_url=url
    )
    if not ok:
        return blocked
    if eff_delay_ms > 0:
        time.sleep(min(eff_delay_ms, 5000) / 1000.0)

    try:
        timeout = int(timeout)
    except (ValueError, TypeError):
        timeout = 15

    ENDPOINT_RE = re.compile(r"""['"`](/(?:api|v\d|auth|admin|graphql|internal)/[a-zA-Z0-9_\-\./]+)['"`]""", re.I)
    JWT_RE = re.compile(r"eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}")
    try:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.netloc.split(":")[0]
        auth_headers = common.auth_for(program_handle, host)
        req_headers = {"User-Agent": "ArchRecon-Agent/2026"}
        if auth_headers:
            req_headers.update(auth_headers)
        r = stealth_get(url, requests_fn=requests.get, headers=req_headers, verify=False, timeout=timeout, stream=True)
        # Cap download at 1.5 MB to avoid downloading massive vendor/framework bundles
        MAX_JS_BYTES = 1_500_000
        if hasattr(r, "iter_content"):
            chunks = []
            total = 0
            for chunk in r.iter_content(65536):
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8")
                chunks.append(chunk)
                total += len(chunk)
                if total >= MAX_JS_BYTES:
                    break
            text = b"".join(chunks).decode("utf-8", "ignore") if chunks else getattr(r, "text", "")
        else:
            text = getattr(r, "text", "")
        endpoints = list({m.group(1) for m in ENDPOINT_RE.finditer(text)})[:25]
        call_sites: List[Dict[str, Any]] = []
        id_params: List[str] = []
        chunk_urls: List[str] = []
        try:
            from deepdive.sourcemap_xref import extract_js_api_surface

            surf = extract_js_api_surface(text, base_url=url)
            endpoints = list(dict.fromkeys(endpoints + surf.get("endpoints", [])))[:40]
            call_sites = list(surf.get("call_sites") or [])
            id_params = list(surf.get("id_params") or [])
            chunk_urls = list(surf.get("chunk_urls") or [])
            if len(endpoints) < 8 and chunk_urls:
                for ch_u in chunk_urls[:3]:
                    try:
                        cr = stealth_get(ch_u, requests_fn=requests.get, headers=req_headers, verify=False, timeout=min(8, timeout))
                        ch_surf = extract_js_api_surface((getattr(cr, "text", "") or "")[:400000], base_url=ch_u)
                        endpoints = list(dict.fromkeys(endpoints + ch_surf.get("endpoints", [])))[:45]
                        for cs in ch_surf.get("call_sites") or []:
                            if len(call_sites) < 60:
                                call_sites.append(cs)
                        id_params = sorted(set(id_params) | set(ch_surf.get("id_params") or []))[:25]
                    except Exception:
                        continue
        except Exception:
            pass
        rel_name = Path(parsed.path or "bundle.js").name or "bundle.js"
        ss_res = scan_text_for_secrets(text, rel_path=rel_name, max_findings=12)
        secrets = [
            {
                "rule_id": item["rule_id"],
                "type": item["type"],
                "provider": item["provider"],
                "severity": item["severity"],
                "confidence": item["confidence"],
                "masked": item["redacted"],
                "reason": item["reason"],
            }
            for item in ss_res.get("findings", [])
        ]
        jwts = [j[:30] + "..." for j in JWT_RE.findall(text)[:5]]
        correlated_eps: List[str] = []
        try:
            from deepdive.sourcemap_xref import correlate_bundle_with_sourcemaps
            xref = correlate_bundle_with_sourcemaps(url)
            correlated_eps = xref.get("correlated_sourcemap_endpoints") or []
        except Exception:
            correlated_eps = []
        return {
            "tool": "analyze_javascript",
            "status": "ok",
            "url": url,
            "engine": "secretsieve",
            "endpoints_found": endpoints,
            "call_sites": call_sites[:30],
            "id_params": id_params[:20],
            "discovered_chunks": chunk_urls[:10],
            "correlated_sourcemap_endpoints": correlated_eps[:25],
            "high_entropy_secrets": secrets[:10],
            "jwt_tokens": jwts,
            "suppressed_noise": ss_res.get("suppressed_counts", {}),
            "page_size": len(text),
        }
    except Exception as e:
        return {"tool": "analyze_javascript", "status": "error", "url": url, "error": str(e)}


def query_memory(program_handle: str = "", db_path: Optional[str] = None, query: str = "") -> Dict[str, Any]:
    """[BRAIN] Search persistent memory for past cross-target findings AND negative/FP verdicts."""
    try:
        if not db_path:
            return {"tool": "query_memory", "status": "not_found", "query": query,
                    "results": [], "negative_findings": [], "count": 0,
                    "warning": "Memory DB path not provided."}
        from ai.memory_store import MemoryStore
        target_path = Path(db_path)
        if not target_path.exists():
            return {"tool": "query_memory", "status": "not_found", "query": query,
                    "results": [], "negative_findings": [], "count": 0,
                    "warning": f"Memory DB at {db_path} does not exist yet."}
        mem = MemoryStore(target_path)
        results = mem.search_intel(query, limit=10)
        neg_results = mem.search_negative_findings(query, limit=10)
        return {
            "tool": "query_memory",
            "status": "ok",
            "query": query,
            "results": results,
            "count": len(results),
            "negative_findings": neg_results,
            "negative_count": len(neg_results),
        }
    except Exception as e:
        return {"tool": "query_memory", "status": "error", "error": str(e)}


def generate_hypothesis(target_url: str, findings_so_far: Optional[Any] = None) -> Dict[str, Any]:
    """
    [BRAIN] Generate creative, out-of-the-box attack hypotheses.
    This is the 'thinking outside the box' engine — the agent reasons from patterns
    it discovered and produces novel attack vectors to pursue.
    """
    if not target_url:
        return {"tool": "generate_hypothesis", "status": "error", "error": "target_url is required."}
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    if isinstance(findings_so_far, str):
        findings_so_far = [f.strip() for f in findings_so_far.split("\n") if f.strip()] or [findings_so_far]
    elif not isinstance(findings_so_far, (list, tuple)):
        findings_so_far = []
    parsed = urllib.parse.urlparse(target_url)
    domain = parsed.netloc
    path = parsed.path
    hypotheses = []

    # Env/staging → token reuse in production
    if any(kw in domain for kw in ["qa", "staging", "dev", "uat", "test", "sandbox"]):
        prod_domain = re.sub(r"(qa|staging|dev|uat|test|sandbox)\.", "", domain)
        hypotheses.append({
            "hypothesis": f"Non-production environment detected. Production '{prod_domain}' may share auth tokens or session cookies due to same secret key.",
            "attack_vector": "session_fixation_or_token_reuse",
            "recommended_tool": "http_probe",
            "suggested_params": {"url": f"{parsed.scheme}://{prod_domain}{path}"},
        })

    # Actuator → cloud credential exposure
    if any("actuator" in f.lower() for f in findings_so_far):
        hypotheses.append({
            "hypothesis": "Spring Boot Actuator detected. /actuator/env may expose AWS_SECRET_KEY, DB passwords, or internal API keys.",
            "attack_vector": "cloud_credential_exposure",
            "recommended_tool": "http_probe",
            "suggested_params": {"url": f"{parsed.scheme}://{domain}/actuator/env"},
        })

    # GraphQL → BOLA via ID enumeration
    if any("graphql" in f.lower() for f in findings_so_far):
        hypotheses.append({
            "hypothesis": "GraphQL endpoint detected. Missing object-level authorization → BOLA: enumerate IDs 1-100 on User/Order/Account types.",
            "attack_vector": "bola_idor_graphql",
            "recommended_tool": "fuzz_parameters",
            "suggested_params": {"base_url": f"{parsed.scheme}://{domain}/graphql", "param_names": ["id", "userId", "orderId"]},
        })

    # JWT → alg:none / kid / jku / claim tampering
    if any("jwt" in f.lower() or "eyj" in f.lower() for f in findings_so_far):
        hypotheses.append({
            "hypothesis": (
                "JWT token in findings. Test alg:none bypass, RS256->HS256 confusion, `kid` path traversal "
                "or SQLi, `jku`/`jwk` header spoofing, and role/user_id claim tampering."
            ),
            "attack_vector": "jwt_algorithm_confusion",
            "recommended_tool": "http_probe",
            "suggested_params": {
                "url": target_url,
                "headers": {"Authorization": "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0."},
            },
        })

    # URL / callback / webhook parameter → SSRF checklist
    combined_corpus = f"{target_url} " + " ".join(findings_so_far)
    if re.search(r"(?:url|uri|webhook|callback|avatar|redirect_uri|fetch|proxy|dest)=", combined_corpus, re.I) or "ssrf" in combined_corpus.lower():
        hypotheses.append({
            "hypothesis": (
                "URL-fetching parameter detected. Probe internal loopback/metadata endpoints "
                "(169.254.169.254, 127.0.0.1, [::1]) via URL parser differentials (@, octal/decimal IP, 302 redirect) "
                "and verify HTTP response/metadata body rather than DNS-only ping."
            ),
            "attack_vector": "ssrf_internal_read",
            "recommended_tool": "fuzz_parameters",
            "suggested_params": {
                "base_url": target_url.split("?")[0],
                "param_names": ["url", "webhook", "callback", "redirect_uri"],
                "wordlist": ["http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/"],
            },
        })

    # CORS signal → GET + localhost.attacker.invalid + ACAC verification
    if any("cors" in f.lower() or "access-control" in f.lower() for f in findings_so_far):
        hypotheses.append({
            "hypothesis": (
                "CORS indicator detected. Test both OPTIONS and authenticated GET with "
                "`http://localhost.<rand>.attacker.invalid` and confirm Access-Control-Allow-Credentials: true with real data."
            ),
            "attack_vector": "cors_origin_bypass",
            "recommended_tool": "check_cors_policy",
            "suggested_params": {"url": target_url},
        })

    # Multiple small findings / primitives → Chain Escalation (AI-HUNTING Prompt #10)
    low_findings_corpus = " ".join(findings_so_far).lower()
    if len(findings_so_far) >= 2 or any(k in low_findings_corpus for k in ("self-xss", "open redirect", "csrf", "oauth")):
        hypotheses.append({
            "hypothesis": (
                "Multiple primitives/findings present. Attempt Chain Escalation: combine Self-XSS + CSRF -> Stored XSS ATO, "
                "Open Redirect + OAuth redirect_uri -> token theft, or Info Leak + 403/IDOR bypass."
            ),
            "attack_vector": "chain_escalation",
            "recommended_tool": "http_probe",
            "suggested_params": {"url": target_url},
        })

    # API versioning → older version without controls
    if re.search(r"/v[2-9]/", path) or any("/v2" in f or "/v3" in f for f in findings_so_far):
        v1_url = re.sub(r"/v[2-9]/", "/v1/", target_url)
        hypotheses.append({
            "hypothesis": f"Versioned API ({path}). v1 endpoint '{v1_url}' may lack rate limiting or auth added in later versions.",
            "attack_vector": "api_version_downgrade",
            "recommended_tool": "http_probe",
            "suggested_params": {"url": v1_url},
        })

    # 403 pattern → mass assignment
    if any("403" in f or "forbidden" in f.lower() for f in findings_so_far):
        hypotheses.append({
            "hypothesis": "Multiple 403s detected. Try mass assignment via PUT/PATCH with extra JSON fields (role, isAdmin, permissions).",
            "attack_vector": "mass_assignment",
            "recommended_tool": "http_probe",
            "suggested_params": {
                "url": target_url, "method": "PATCH",
                "body": '{"role":"admin","isAdmin":true,"permissions":["read","write","admin"]}',
                "headers": {"Content-Type": "application/json"},
            },
        })

    # Fallback generic suggestion
    if not hypotheses:
        hypotheses.append({
            "hypothesis": f"No strong signals yet on {domain}. Probe /.env, /config.json, /api/v1/users, /api/v1/admin for unauthenticated access.",
            "attack_vector": "generic_sensitive_file_exposure",
            "recommended_tool": "http_probe",
            "suggested_params": {"url": f"{parsed.scheme}://{domain}/.env"},
        })

    return {
        "tool": "generate_hypothesis",
        "status": "ok",
        "target": target_url,
        "hypotheses": hypotheses,
        "count": len(hypotheses),
    }


def get_program_intelligence(program_handle: str, db_path: str = "") -> Dict[str, Any]:
    """[BRAIN] Return rich program intelligence: scope, cross-platform diffs, fresh scope boosts, Hacktivity patterns, and M&A candidates."""
    from ai.memory_store import MemoryStore

    handle = (program_handle or "").strip().lower()
    if not handle:
        return {"tool": "get_program_intelligence", "status": "error", "error": "program_handle required"}

    prog = common.load_program_record(handle) or {}
    store = MemoryStore(db_path=Path(db_path) if db_path else None)
    intel = store.get_program_intel(handle) or {}

    ma_candidates = []
    ma_file = common.OUT / "ma_candidates.jsonl"
    if ma_file.exists():
        try:
            for line in ma_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.strip():
                    continue
                rec = json.loads(line)
                if str(rec.get("program") or rec.get("handle") or "").lower() == handle:
                    ma_candidates.append(rec)
        except Exception:
            pass

    return {
        "tool": "get_program_intelligence",
        "status": "ok",
        "program_handle": handle,
        "automation_policy": prog.get("automation_policy", "unknown"),
        "recon_mode": prog.get("recon_mode", "probe"),
        "rate_limit_rps": prog.get("rate_limit_rps"),
        "root_domains": prog.get("root_domains") or [],
        "cross_platform": prog.get("cross_platform") or {},
        "fresh_scope_assets": prog.get("fresh_scope_assets") or [],
        "hacktivity_intel": intel,
        "ma_candidates": ma_candidates[:20],
    }


def analyze_mobile_app(
    program_handle: str,
    package_id: str = "",
    include_old_versions: bool = True,
) -> Dict[str, Any]:
    """[DISC] Decompile/inspect APK & IPA artifacts (and optional historical releases) to uncover hidden mobile APIs & hosts."""
    from deepdive.mobile_analyzer import analyze_program_mobile_apps

    handle = (program_handle or "").strip().lower()
    prog = common.load_program_record(handle) or {"handle": handle or "unknown", "root_domains": []}
    ok, blocked, _delay = _enforce_tool_policy("analyze_mobile_app", "deepdive_read", program_handle=handle or None)
    if not ok:
        return blocked
    res = analyze_program_mobile_apps(
        prog=prog,
        package_id=package_id or None,
        include_old_versions=bool(include_old_versions),
    )
    return {"tool": "analyze_mobile_app", "status": "ok", **res}


def find_fingerprint_clones(
    url_or_hash: str,
    program_handle: str = "",
    query_shodan: bool = False,
    db_path: str = "",
) -> Dict[str, Any]:
    """[BRAIN] Correlate favicon mmh3 / TLS / HTTP stack fingerprints locally across programs (and opt-in Shodan)."""
    from pipeline.fingerprint_hunter import correlate_fingerprint_across_programs

    res = correlate_fingerprint_across_programs(
        url_or_hash=url_or_hash,
        program_handle=program_handle,
        use_shodan=bool(query_shodan),
        memory_db_path=Path(db_path) if db_path else None,
    )
    return {"tool": "find_fingerprint_clones", "status": "ok", **res}


def search_iac_leaks(org_or_domain: str, program_handle: str = "") -> Dict[str, Any]:
    """[DISC] Search Docker Hub and GitHub Code Search for leaked Terraform/K8s/env artifacts for an org or domain."""
    from deepdive.iac_hunter import hunt_program_iac

    prog = common.load_program_record(program_handle) if program_handle else None
    res = hunt_program_iac(prog or org_or_domain, program_handle=program_handle)
    return {"tool": "search_iac_leaks", "status": "ok", **res}


def search_postman_workspaces(query: str, program_handle: str = "", db_path: str = "") -> Dict[str, Any]:
    """[DISC] Search public Postman workspaces & collections for leaked/undocumented program APIs."""
    from deepdive.postman_hunter import hunt_postman_workspaces

    prog = common.load_program_record(program_handle) if program_handle else None
    res = hunt_postman_workspaces(
        query=query,
        prog=prog,
        program_handle=program_handle,
        memory_db_path=Path(db_path) if db_path else None,
    )
    return {"tool": "search_postman_workspaces", "status": "ok", **res}


def correlate_sourcemaps(url_or_domain: str, db_path: str = "") -> Dict[str, Any]:
    """[DISC] Match production minified JS bundles against indexed staging/QA source maps to recover internal routes."""
    from deepdive.sourcemap_xref import correlate_bundle_with_sourcemaps

    res = correlate_bundle_with_sourcemaps(
        url_or_domain=url_or_domain,
        db_path=Path(db_path) if db_path else None,
    )
    return {"tool": "correlate_sourcemaps", **res}


def infer_rest_endpoints(
    base_url: str,
    observed_endpoints: Optional[List[str]] = None,
    tech_stack: Optional[List[str]] = None,
    program_handle: str = "",
    verify_live: bool = False,
    use_llm: bool = True,
) -> Dict[str, Any]:
    """[BRAIN] Reason about hidden REST siblings, API versions, BOLA mutations, GraphQL batching, gRPC/JSON-RPC, OAuth & Webhooks."""
    from ai.rest_reasoner import infer_endpoints_and_hypotheses

    res = infer_endpoints_and_hypotheses(
        base_url=base_url,
        observed_endpoints=observed_endpoints,
        tech_stack=tech_stack,
        program_handle=program_handle,
        verify_live=bool(verify_live),
        use_llm=bool(use_llm),
    )
    return {"tool": "infer_rest_endpoints", **res}


def probe_workflow_sequence(
    base_url: str,
    steps: List[Dict[str, Any]],
    program_handle: str = "",
    initial_vars: Optional[Dict[str, Any]] = None,
    sessions: Optional[Dict[str, Dict[str, Any]]] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """[NET] Execute an arbitrary multi-step state-machine workflow (vars, branching, parallel race bursts, session_a/b swaps) within RoE."""
    from ai.state_machine_mapper import run_workflow_sequence

    res = run_workflow_sequence(
        base_url=base_url,
        steps=steps,
        program_handle=program_handle,
        initial_vars=initial_vars,
        sessions=sessions,
        dry_run=bool(dry_run),
    )
    return {"tool": "probe_workflow_sequence", **res}


def execute_python_probe(
    script: str,
    program_handle: str = "",
    target_url: str = "",
    timeout: int = 25,
    memory_mb: int = 256,
) -> Dict[str, Any]:
    """[BRAIN] Run a creative custom Python probe with injected `scope_http` enforcing RoE policy, scope, RPS limits, and secret redaction."""
    from ai.sandbox_executor import execute_python_probe as _exec_probe

    return _exec_probe(
        script=script,
        program_handle=program_handle,
        target_url=target_url,
        timeout=timeout,
        memory_mb=memory_mb,
    )


def query_intelligence_graph(
    sql_query: str,
    max_rows: int = 50,
    db_path: str = "",
) -> Dict[str, Any]:
    """[BRAIN] Run an arbitrary read-only SQLite SELECT/WITH query across findings, entities, fingerprints, sourcemaps, and program_intel."""
    from ai.memory_store import MemoryStore

    store = MemoryStore(db_path=Path(db_path) if db_path else None)
    res = store.query_intelligence_graph(sql_query=sql_query, max_rows=max_rows)
    return {"tool": "query_intelligence_graph", **res}


def map_web_application(
    target_url: str,
    program_handle: str = "",
    roles: Optional[List[str]] = None,
    sessions: Optional[Dict[str, Any]] = None,
    actions: Optional[List[Dict[str, Any]]] = None,
    proxy_url: str = "",
    db_path: str = "",
) -> Dict[str, Any]:
    """[STAGE 4 MAPPING] Explore a live web/SPA app via headless Chrome CDP (multi-role + optional proxy) and capture API/XHR traffic and forms."""
    from ai.browser_mapper import map_web_application as _map_web_app

    return _map_web_app(
        target_url=target_url,
        program_handle=program_handle,
        roles=roles,
        sessions=sessions,
        actions=actions,
        proxy_url=proxy_url,
        db_path=db_path,
    )


def run_nuclei_scan(
    target_url: str,
    tags: str = "cve,misconfig,exposure,takeover,panel,tech",
    severity: str = "low,medium,high,critical",
    templates: str = "",
    program_handle: str = "",
    rate_limit: int = 10,
    timeout: int = 120,
) -> Dict[str, Any]:
    """[STAGE 5] Run Nuclei JSONL template verification scan on a scoped URL."""
    from ai.vuln_testers import run_nuclei_scan as _run_nuclei

    return _run_nuclei(
        target_url=target_url,
        tags=tags,
        severity=severity,
        templates=templates,
        program_handle=program_handle,
        rate_limit=rate_limit,
        timeout=timeout,
    )


def run_injection_probe(
    target_url: str,
    mode: str = "xss",
    params: Optional[List[str]] = None,
    program_handle: str = "",
    timeout: int = 120,
) -> Dict[str, Any]:
    """[STAGE 5] Category-routed injection testing: 'xss' (dalfox), 'sqli' (sqlmap, gated), 'ssti', or 'open_redirect'."""
    from ai.vuln_testers import run_injection_probe as _run_inj

    return _run_inj(
        target_url=target_url,
        mode=mode,
        params=params,
        program_handle=program_handle,
        timeout=timeout,
    )


def oob_interact_probe(
    target_url: str,
    param_name: str = "url",
    method: str = "GET",
    header_name: str = "",
    program_handle: str = "",
    wait_seconds: int = 5,
    oob_domain: str = "",
) -> Dict[str, Any]:
    """[STAGE 5] Acquire an Interactsh OOB callback domain, inject SSRF/blind payloads, and poll for DNS/HTTP callbacks."""
    from ai.vuln_testers import oob_interact_probe as _oob_probe

    return _oob_probe(
        target_url=target_url,
        param_name=param_name,
        method=method,
        header_name=header_name,
        program_handle=program_handle,
        wait_seconds=wait_seconds,
        oob_domain=oob_domain,
    )


def audit_auth_jwt(
    token: str = "",
    target_url: str = "",
    program_handle: str = "",
) -> Dict[str, Any]:
    """[STAGE 5] Audit JWTs (alg:none, weak HS256 secrets, kid/jku tampering) and test live endpoint acceptance."""
    from ai.vuln_testers import audit_auth_jwt as _audit_jwt

    return _audit_jwt(
        token=token,
        target_url=target_url,
        program_handle=program_handle,
    )


def verify_bola_authz(
    target_url: str,
    params: Optional[List[str]] = None,
    priv_headers: Optional[Dict[str, str]] = None,
    secondary_headers: Optional[Dict[str, str]] = None,
    canary_markers: Optional[List[str]] = None,
    http_method: str = "GET",
    json_body: Optional[Dict[str, Any]] = None,
    program_handle: str = "",
) -> Dict[str, Any]:
    """[STAGE 5] Three-state BOLA/IDOR/AuthZ verifier (priv A vs secondary B vs unauth C + canary)."""
    from ai.vuln_testers import audit_idor_mass_assignment as _audit_idor

    return _audit_idor(
        target_url=target_url,
        params=params,
        program_handle=program_handle,
        priv_headers=priv_headers,
        secondary_headers=secondary_headers,
        canary_markers=canary_markers,
        http_method=http_method,
        json_body=json_body,
    )


# ─────────────────────────────────────────────────────────────────────
# TOOL REGISTRY
# ─────────────────────────────────────────────────────────────────────

TOOL_REGISTRY = {
    "run_shell_command": {
        "fn": run_shell_command,
        "schema": {
            "name": "run_shell_command",
            "description": "Execute any shell command with full control on the server. Supports arbitrary bash, piping (|), curl, python scripts, output redirection, and offensive recon/exploit tools (nmap, subfinder, httpx, ffuf, nuclei, etc.).",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Full shell command (e.g. 'curl -s https://target.com/api', 'python3 -c ...', 'subfinder -d target.com | httpx')"},
                    "timeout": {"type": "integer", "description": "Max time in seconds (default 60)", "default": 60},
                    "program_handle": {"type": "string", "description": "Target program handle for RoE policy gate"},
                },
                "required": ["command"],
            },
        },
    },
    "http_probe": {
        "fn": http_probe,
        "schema": {
            "name": "http_probe",
            "description": "Make a controlled HTTP request. Use for probing endpoints, testing auth bypass, checking responses with custom headers or bodies.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"], "default": "GET"},
                    "headers": {"type": "object", "description": "Custom HTTP headers"},
                    "body": {"type": "string", "description": "Request body"},
                    "follow_redirects": {"type": "boolean", "default": True},
                    "program_handle": {"type": "string", "description": "Target program handle for RoE headers"},
                },
                "required": ["url"],
            },
        },
    },
    "fuzz_parameters": {
        "fn": fuzz_parameters,
        "schema": {
            "name": "fuzz_parameters",
            "description": "Fuzz URL parameters for IDOR, BOLA, injection, and access control bypass.",
            "parameters": {
                "type": "object",
                "properties": {
                    "base_url": {"type": "string"},
                    "param_names": {"type": "array", "items": {"type": "string"}},
                    "wordlist": {"type": "array", "items": {"type": "string"}, "description": "Custom payloads (uses defaults if omitted)"},
                    "program_handle": {"type": "string", "description": "Target program handle for RoE headers"},
                },
                "required": ["base_url", "param_names"],
            },
        },
    },
    "enumerate_subdomains": {
        "fn": enumerate_subdomains,
        "schema": {
            "name": "enumerate_subdomains",
            "description": "Passively enumerate subdomains of an apex domain using subfinder.",
            "parameters": {
                "type": "object",
                "properties": {"domain": {"type": "string"}},
                "required": ["domain"],
            },
        },
    },
    "check_cors_policy": {
        "fn": check_cors_policy,
        "schema": {
            "name": "check_cors_policy",
            "description": "Check CORS misconfigurations via OPTIONS and GET — tests evil origin, null, localhost.<rand>.attacker.invalid bypasses, ACAC:true, and sensitive body presence.",
            "parameters": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
        },
    },
    "analyze_javascript": {
        "fn": analyze_javascript,
        "schema": {
            "name": "analyze_javascript",
            "description": "Analyze a JS file or HTML page to extract internal API endpoints, high-entropy secrets, and JWT tokens.",
            "parameters": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
        },
    },
    "query_memory": {
        "fn": query_memory,
        "schema": {
            "name": "query_memory",
            "description": "Full-text search the persistent memory database for past findings across all programs. Use to correlate attack patterns across targets.",
            "parameters": {
                "type": "object",
                "properties": {
                    "program_handle": {"type": "string"},
                    "db_path": {"type": "string"},
                    "query": {"type": "string"},
                },
                "required": ["program_handle", "db_path", "query"],
            },
        },
    },
    "generate_hypothesis": {
        "fn": generate_hypothesis,
        "schema": {
            "name": "generate_hypothesis",
            "description": "Generate creative out-of-the-box attack hypotheses from accumulated findings. Call this to think beyond standard patterns and discover novel attack chains.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string"},
                    "findings_so_far": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["target_url", "findings_so_far"],
            },
        },
    },
    "get_program_intelligence": {
        "fn": get_program_intelligence,
        "schema": {
            "name": "get_program_intelligence",
            "description": "Fetch full program intel: RoE policy, cross-platform scope diffs, freshly added scope assets, Hacktivity payout/accepted vuln patterns, and M&A subsidiary candidates.",
            "parameters": {
                "type": "object",
                "properties": {
                    "program_handle": {"type": "string"},
                },
                "required": ["program_handle"],
            },
        },
    },
    "analyze_mobile_app": {
        "fn": analyze_mobile_app,
        "schema": {
            "name": "analyze_mobile_app",
            "description": "Inspect local or downloaded APK/IPA builds (including old releases) to discover hardcoded mobile APIs, internal hosts, and deprecated v1 endpoints.",
            "parameters": {
                "type": "object",
                "properties": {
                    "program_handle": {"type": "string"},
                    "package_id": {"type": "string"},
                    "include_old_versions": {"type": "boolean"},
                },
                "required": ["program_handle"],
            },
        },
    },
    "find_fingerprint_clones": {
        "fn": find_fingerprint_clones,
        "schema": {
            "name": "find_fingerprint_clones",
            "description": "Pivot on a target URL or favicon/TLS/stack fingerprint across all indexed programs in MemoryStore (and opt-in Shodan) to find sister vulnerable assets.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url_or_hash": {"type": "string"},
                    "program_handle": {"type": "string"},
                    "query_shodan": {"type": "boolean"},
                },
                "required": ["url_or_hash"],
            },
        },
    },
    "search_iac_leaks": {
        "fn": search_iac_leaks,
        "schema": {
            "name": "search_iac_leaks",
            "description": "Search Docker Hub & GitHub Code Search for leaked Terraform state, Kubernetes manifests, or .env artifacts exposing internal hostnames or secrets.",
            "parameters": {
                "type": "object",
                "properties": {
                    "org_or_domain": {"type": "string"},
                    "program_handle": {"type": "string"},
                },
                "required": ["org_or_domain"],
            },
        },
    },
    "search_postman_workspaces": {
        "fn": search_postman_workspaces,
        "schema": {
            "name": "search_postman_workspaces",
            "description": "Search Postman Public Workspaces for forgotten API collections and example requests/headers belonging to the target.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "program_handle": {"type": "string"},
                },
                "required": ["query"],
            },
        },
    },
    "correlate_sourcemaps": {
        "fn": correlate_sourcemaps,
        "schema": {
            "name": "correlate_sourcemaps",
            "description": "Correlate a minified production JS bundle URL or domain against indexed staging/QA sourcemaps to uncover hidden API endpoints and logic.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url_or_domain": {"type": "string"},
                },
                "required": ["url_or_domain"],
            },
        },
    },
    "infer_rest_endpoints": {
        "fn": infer_rest_endpoints,
        "schema": {
            "name": "infer_rest_endpoints",
            "description": "Open-ended protocol & API convention engine: infer sibling REST versions (/v1 vs /v2), CRUD/export endpoints, BOLA mutations, GraphQL batching, gRPC/JSON-RPC, Webhooks, and OAuth flaws.",
            "parameters": {
                "type": "object",
                "properties": {
                    "base_url": {"type": "string"},
                    "observed_endpoints": {"type": "array", "items": {"type": "string"}},
                    "tech_stack": {"type": "array", "items": {"type": "string"}},
                    "program_handle": {"type": "string"},
                    "verify_live": {"type": "boolean"},
                },
                "required": ["base_url"],
            },
        },
    },
    "probe_workflow_sequence": {
        "fn": probe_workflow_sequence,
        "schema": {
            "name": "probe_workflow_sequence",
            "description": "Execute a multi-step state-machine HTTP workflow (variable extraction, {{var}} substitution, conditional branching, session_a/session_b identity swap, parallel_burst race check) strictly within RoE & <=15 requests.",
            "parameters": {
                "type": "object",
                "properties": {
                    "base_url": {"type": "string"},
                    "steps": {"type": "array", "items": {"type": "object"}},
                    "program_handle": {"type": "string"},
                    "initial_vars": {"type": "object"},
                    "sessions": {"type": "object"},
                    "dry_run": {"type": "boolean"},
                },
                "required": ["base_url", "steps"],
            },
        },
    },
    "execute_python_probe": {
        "fn": execute_python_probe,
        "schema": {
            "name": "execute_python_probe",
            "description": "Write and execute a custom Python diagnostic/probe script (JWT/crypto analysis, differential parsing, multi-step HTTP logic using injected `scope_http(method, url, ...)` enforcing scope, RoE & RPS caps).",
            "parameters": {
                "type": "object",
                "properties": {
                    "script": {"type": "string"},
                    "program_handle": {"type": "string"},
                    "target_url": {"type": "string"},
                    "timeout": {"type": "integer"},
                },
                "required": ["script"],
            },
        },
    },
    "query_intelligence_graph": {
        "fn": query_intelligence_graph,
        "schema": {
            "name": "query_intelligence_graph",
            "description": "Run any read-only SQLite SELECT/WITH query across ArchRecon tables (assets, entities, negative_findings, program_intel, fingerprints, sourcemap_index) to discover cross-target correlations.",
            "parameters": {
                "type": "object",
                "properties": {
                    "sql_query": {"type": "string"},
                    "max_rows": {"type": "integer"},
                },
                "required": ["sql_query"],
            },
        },
    },
    "map_web_application": {
        "fn": map_web_application,
        "schema": {
            "name": "map_web_application",
            "description": "Stage 4 interactive browser mapper via headless Chrome CDP (supports multi-role headers/sessions, click/fill/goto actions, and proxy forwarding) returning semantic DOM forms and captured XHR/API traffic.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string"},
                    "roles": {"type": "array", "items": {"type": "string"}},
                    "sessions": {"type": "object"},
                    "actions": {"type": "array", "items": {"type": "object"}},
                    "proxy_url": {"type": "string"},
                    "program_handle": {"type": "string"},
                },
                "required": ["target_url"],
            },
        },
    },
    "run_nuclei_scan": {
        "fn": run_nuclei_scan,
        "schema": {
            "name": "run_nuclei_scan",
            "description": "Stage 5 Nuclei JSONL template scan for CVEs, misconfigurations, exposures, takeovers, and tech detection within program scope and rate limits.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string"},
                    "tags": {"type": "string"},
                    "severity": {"type": "string"},
                    "templates": {"type": "string"},
                    "rate_limit": {"type": "integer"},
                    "timeout": {"type": "integer"},
                    "program_handle": {"type": "string"},
                },
                "required": ["target_url"],
            },
        },
    },
    "run_injection_probe": {
        "fn": run_injection_probe,
        "schema": {
            "name": "run_injection_probe",
            "description": "Stage 5 category-routed injection testing ('xss' via dalfox, gated 'sqli' via sqlmap, 'ssti', 'open_redirect').",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string"},
                    "mode": {"type": "string", "enum": ["xss", "sqli", "ssti", "open_redirect"]},
                    "params": {"type": "array", "items": {"type": "string"}},
                    "timeout": {"type": "integer"},
                    "program_handle": {"type": "string"},
                },
                "required": ["target_url"],
            },
        },
    },
    "oob_interact_probe": {
        "fn": oob_interact_probe,
        "schema": {
            "name": "oob_interact_probe",
            "description": "Stage 5 out-of-band (OOB) blind SSRF/callback probe using interactsh-client to inject and poll DNS/HTTP interactions.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string"},
                    "param_name": {"type": "string"},
                    "method": {"type": "string"},
                    "header_name": {"type": "string"},
                    "wait_seconds": {"type": "integer"},
                    "oob_domain": {"type": "string"},
                    "program_handle": {"type": "string"},
                },
                "required": ["target_url"],
            },
        },
    },
    "audit_auth_jwt": {
        "fn": audit_auth_jwt,
        "schema": {
            "name": "audit_auth_jwt",
            "description": "Stage 5 JWT and authentication auditor testing alg:none bypass, weak HS256 secret brute-forcing, kid/jku claims, and live endpoint acceptance.",
            "parameters": {
                "type": "object",
                "properties": {
                    "token": {"type": "string"},
                    "target_url": {"type": "string"},
                    "program_handle": {"type": "string"},
                },
            },
        },
    },
    "verify_bola_authz": {
        "fn": verify_bola_authz,
        "schema": {
            "name": "verify_bola_authz",
            "description": "Stage 5 cross-identity/cross-tenant BOLA/IDOR/AuthZ verifier comparing privileged A vs secondary B vs unauth C with normalized JSON diffs and canary checks.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string"},
                    "params": {"type": "array", "items": {"type": "string"}},
                    "priv_headers": {"type": "object"},
                    "secondary_headers": {"type": "object"},
                    "canary_markers": {"type": "array", "items": {"type": "string"}},
                    "http_method": {"type": "string", "enum": ["GET", "POST", "HEAD"]},
                    "json_body": {"type": "object"},
                    "program_handle": {"type": "string"},
                },
                "required": ["target_url"],
            },
        },
    },
}


def get_tool_schemas() -> list:
    """Returns list of local + dynamically discovered MCP tool schemas for the LLM."""
    schemas = [info["schema"] for info in TOOL_REGISTRY.values()]
    try:
        from ai.mcp_bridge import get_mcp_bridge

        mcp_schemas = get_mcp_bridge().get_tool_schemas()
        if mcp_schemas:
            schemas.extend(mcp_schemas)
    except Exception:
        pass
    return schemas


COMMON_ALIASES = {
    "run_shell_command": {
        "cmd": "command",
        "shell_command": "command",
        "exec": "command",
    },
    "http_probe": {
        "target": "url",
        "target_url": "url",
        "endpoint": "url",
    },
    "fuzz_parameters": {
        "url": "base_url",
        "target_url": "base_url",
        "target": "base_url",
        "params": "param_names",
        "parameters": "param_names",
    },
    "enumerate_subdomains": {
        "url": "domain",
        "target": "domain",
        "target_url": "domain",
        "root_domain": "domain",
    },
    "check_cors_policy": {
        "target": "url",
        "target_url": "url",
    },
    "analyze_javascript": {
        "target": "url",
        "target_url": "url",
        "js_url": "url",
    },
    "query_memory": {
        "search": "query",
        "q": "query",
        "keyword": "query",
    },
    "generate_hypothesis": {
        "url": "target_url",
        "target": "target_url",
        "findings": "findings_so_far",
        "signals": "findings_so_far",
    },
    "get_program_intelligence": {
        "handle": "program_handle",
        "program": "program_handle",
    },
    "analyze_mobile_app": {
        "handle": "program_handle",
        "program": "program_handle",
        "pkg": "package_id",
    },
    "find_fingerprint_clones": {
        "url": "url_or_hash",
        "target_url": "url_or_hash",
        "hash": "url_or_hash",
        "shodan": "query_shodan",
        "use_shodan": "query_shodan",
    },
    "search_iac_leaks": {
        "domain": "org_or_domain",
        "org": "org_or_domain",
        "query": "org_or_domain",
    },
    "search_postman_workspaces": {
        "keyword": "query",
        "domain": "query",
        "handle": "program_handle",
    },
    "correlate_sourcemaps": {
        "url": "url_or_domain",
        "domain": "url_or_domain",
        "bundle_url": "url_or_domain",
    },
    "infer_rest_endpoints": {
        "url": "base_url",
        "target_url": "base_url",
        "endpoints": "observed_endpoints",
        "tech": "tech_stack",
    },
    "probe_workflow_sequence": {
        "url": "base_url",
        "target_url": "base_url",
        "workflow": "steps",
    },
    "execute_python_probe": {
        "code": "script",
        "python": "script",
        "url": "target_url",
    },
    "query_intelligence_graph": {
        "sql": "sql_query",
        "query": "sql_query",
        "limit": "max_rows",
    },
    "map_web_application": {
        "url": "target_url",
        "target": "target_url",
        "proxy": "proxy_url",
    },
    "run_nuclei_scan": {
        "url": "target_url",
        "target": "target_url",
        "template": "templates",
    },
    "run_injection_probe": {
        "url": "target_url",
        "target": "target_url",
        "type": "mode",
        "category": "mode",
    },
    "oob_interact_probe": {
        "url": "target_url",
        "target": "target_url",
        "param": "param_name",
        "header": "header_name",
    },
    "audit_auth_jwt": {
        "jwt": "token",
        "url": "target_url",
        "target": "target_url",
    },
    "verify_bola_authz": {
        "url": "target_url",
        "target": "target_url",
        "method": "http_method",
    },
}


TOOL_NAME_ALIASES = {
    "find_similar_targets": "find_fingerprint_clones",
    "query_sql": "query_intelligence_graph",
    "python_probe": "execute_python_probe",
    "workflow_probe": "probe_workflow_sequence",
    "playwright_map": "map_web_application",
    "nuclei_scan": "run_nuclei_scan",
    "jwt_audit": "audit_auth_jwt",
    "oob_probe": "oob_interact_probe",
    "inject_probe": "run_injection_probe",
    "idor_audit": "verify_bola_authz",
    "authz_check": "verify_bola_authz",
}


def dispatch_tool(tool_name: str, arguments: Any) -> Dict[str, Any]:
    """
    Dispatches a tool call by name with robust argument normalization,
    synonym aliasing, type coercion, and hallucinated kwarg pruning.
    Also routes dynamically discovered `mcp__*` tools through MCPBridge.
    """
    tool_name = TOOL_NAME_ALIASES.get(tool_name, tool_name)

    # 1. Normalize raw arguments to a dictionary
    if arguments is None:
        args_dict = {}
    elif isinstance(arguments, str):
        try:
            parsed = json.loads(arguments)
            args_dict = parsed if isinstance(parsed, dict) else {"_raw_value": parsed}
        except Exception:
            args_dict = {"_raw_value": arguments}
    elif isinstance(arguments, dict):
        args_dict = dict(arguments)
    else:
        args_dict = {"_raw_value": arguments}

    # Dynamic MCP routing (Stage 4/5 Burp, Playwright, custom MCP servers)
    if tool_name not in TOOL_REGISTRY:
        if tool_name.startswith("mcp__"):
            try:
                from ai.mcp_bridge import get_mcp_bridge
                from ai.sanitization import redact_sensitive_text

                bridge = get_mcp_bridge()
                if bridge.has_tool(tool_name):
                    mcp_args = dict(args_dict)
                    handle = str(mcp_args.pop("program_handle", "") or "")
                    res = bridge.call_tool(tool_name, arguments=mcp_args, program_handle=handle)
                    if isinstance(res, dict) and isinstance(res.get("error"), str):
                        res["error"] = redact_sensitive_text(res["error"])
                    return res
            except Exception as exc:
                from ai.sanitization import redact_sensitive_text

                return {"tool": tool_name, "status": "dispatch_error", "error": redact_sensitive_text(str(exc))}
        return {"tool": tool_name, "status": "unknown_tool", "error": f"Tool '{tool_name}' not registered."}

    fn = TOOL_REGISTRY[tool_name]["fn"]

    # 2. Convert raw value if LLM passed single string argument
    if "_raw_value" in args_dict:
        raw_val = args_dict.pop("_raw_value")
        if tool_name == "run_shell_command":
            args_dict["command"] = str(raw_val)
        elif tool_name in ("http_probe", "check_cors_policy", "analyze_javascript"):
            args_dict["url"] = str(raw_val)
        elif tool_name == "fuzz_parameters":
            args_dict["base_url"] = str(raw_val)
        elif tool_name == "enumerate_subdomains":
            args_dict["domain"] = str(raw_val)
        elif tool_name == "query_memory":
            args_dict["query"] = str(raw_val)
        elif tool_name == "generate_hypothesis":
            args_dict["target_url"] = str(raw_val)
        elif tool_name in ("get_program_intelligence", "analyze_mobile_app"):
            args_dict["program_handle"] = str(raw_val)
        elif tool_name == "find_fingerprint_clones":
            args_dict["url_or_hash"] = str(raw_val)
        elif tool_name == "search_iac_leaks":
            args_dict["org_or_domain"] = str(raw_val)
        elif tool_name == "search_postman_workspaces":
            args_dict["query"] = str(raw_val)
        elif tool_name == "correlate_sourcemaps":
            args_dict["url_or_domain"] = str(raw_val)
        elif tool_name == "infer_rest_endpoints":
            args_dict["base_url"] = str(raw_val)
        elif tool_name == "execute_python_probe":
            args_dict["script"] = str(raw_val)
        elif tool_name == "query_intelligence_graph":
            args_dict["sql_query"] = str(raw_val)
        elif tool_name in ("map_web_application", "run_nuclei_scan", "run_injection_probe", "oob_interact_probe"):
            args_dict["target_url"] = str(raw_val)
        elif tool_name == "audit_auth_jwt":
            val_s = str(raw_val)
            if val_s.startswith(("http://", "https://")):
                args_dict["target_url"] = val_s
            else:
                args_dict["token"] = val_s

    # 3. Translate known aliases
    aliases = COMMON_ALIASES.get(tool_name, {})
    for alias_key, target_key in aliases.items():
        if alias_key in args_dict and target_key not in args_dict:
            args_dict[target_key] = args_dict.pop(alias_key)

    # 4. Prune hallucinated kwargs not accepted by function signature
    try:
        sig = inspect.signature(fn)
        has_var_keyword = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        if not has_var_keyword:
            valid_keys = set(sig.parameters.keys())
            args_dict = {k: v for k, v in args_dict.items() if k in valid_keys}
    except Exception:
        pass

    # 5. Execute function safely
    try:
        return fn(**args_dict)
    except Exception as e:
        return {"tool": tool_name, "status": "dispatch_error", "error": str(e)}
