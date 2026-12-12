"""
ArchRecon Stage 5 Specialized Vulnerability-Class Testers & OOB Engine (Phase 15).

Category-driven execution wrappers built around server binaries (`nuclei`, `dalfox`,
`sqlmap`, `interactsh-client`) plus pure-Python Auth/JWT/SSTI/Redirect verification:
  - `run_nuclei_scan`: Template-based CVE/misconfig/exposure/XSS scanning with JSONL parsing.
  - `run_injection_probe`: Category-routed XSS (`dalfox`), SQLi (`sqlmap`), SSTI, Open Redirect probes.
  - `oob_interact_probe`: `interactsh-client` OOB DNS/HTTP callback acquisition, SSRF injection & polling.
  - `audit_auth_jwt`: Cryptographic JWT audit (`alg:none`, weak HS256 secret brute, `kid`/`jku` checks) & Auth probes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import requests

from ai.sanitization import redact_sensitive_text
from ai.stealth_http import stealth_get, stealth_request
from common import (
    check_action_policy,
    is_host_in_program_scope,
    load_archhunter_wordlist,
    load_program_record,
)

_WEAK_JWT_SECRETS = (
    "secret",
    "password",
    "123456",
    "changeme",
    "jwt_secret",
    "my_secret_key",
    "supersecret",
    "admin",
    "dev",
    "test",
    "development",
    "default",
    "qwerty",
    "key",
)


def _check_scope_and_gate(
    tool_name: str,
    action: str,
    target_url: str,
    program_handle: str,
) -> tuple[bool, Optional[Dict[str, Any]], float]:
    handle = (program_handle or "").strip().lower()
    if target_url:
        prog_rec = load_program_record(handle) if handle else None
        if prog_rec:
            in_scope, scope_reason = is_host_in_program_scope(target_url, prog_rec)
            if not in_scope:
                return False, {
                    "tool": tool_name,
                    "status": "policy_blocked",
                    "reason": scope_reason,
                    "error": f"Blocked by scope gate ({scope_reason}).",
                }, 3.0
    gate = check_action_policy(action, program_handle=handle or None, target_url=target_url or None)
    if not gate.get("allowed"):
        return False, {
            "tool": tool_name,
            "status": "policy_blocked",
            "reason": gate.get("reason"),
            "error": f"Blocked by RoE policy gate ({gate.get('reason')}).",
        }, 3.0
    eff_rps = float(gate.get("effective_rps") or 3.0)
    return True, gate, eff_rps


def run_nuclei_scan(
    target_url: str,
    tags: str = "cve,misconfig,exposure,takeover,panel,tech",
    severity: str = "low,medium,high,critical",
    templates: str = "",
    program_handle: str = "",
    rate_limit: int = 10,
    timeout: int = 120,
) -> Dict[str, Any]:
    """Run targeted Nuclei JSONL verification scan on a scoped URL."""
    url = (target_url or "").strip()
    if not url or not url.startswith(("http://", "https://")):
        return {"tool": "run_nuclei_scan", "status": "error", "error": "Valid http(s) target_url required"}

    ok, gate_or_err, eff_rps = _check_scope_and_gate("run_nuclei_scan", "workflow_probe", url, program_handle)
    if not ok:
        return gate_or_err  # type: ignore[return-value]

    nuclei_bin = shutil.which("nuclei")
    if not nuclei_bin:
        return {"tool": "run_nuclei_scan", "status": "unavailable", "error": "nuclei binary not installed"}

    capped_rl = max(1, min(int(rate_limit or 10), max(1, int(eff_rps * 2))))
    cmd = [nuclei_bin, "-u", url, "-jsonl", "-silent", "-no-color", "-rl", str(capped_rl)]
    if templates:
        cmd.extend(["-t", str(templates)])
    elif tags:
        cmd.extend(["-tags", str(tags)])
    if severity:
        cmd.extend(["-severity", str(severity)])

    recon_mode = (gate_or_err or {}).get("recon_mode", "probe")
    if recon_mode != "full":
        cmd.extend(["-etags", "dos,fuzz,intrusive,bruteforce"])

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(15, min(int(timeout or 120), 240)))
    except subprocess.TimeoutExpired:
        return {"tool": "run_nuclei_scan", "status": "timeout", "target_url": url, "findings": []}
    except Exception as exc:
        return {"tool": "run_nuclei_scan", "status": "error", "error": redact_sensitive_text(str(exc))}

    findings: List[Dict[str, Any]] = []
    for line in (proc.stdout or "").splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            item = json.loads(s)
        except Exception:
            continue
        info = item.get("info") or {}
        findings.append(
            {
                "template_id": item.get("template-id") or item.get("templateID") or "",
                "name": info.get("name") or "",
                "severity": info.get("severity") or "",
                "matched_at": redact_sensitive_text(str(item.get("matched-at") or url)),
                "matcher_name": item.get("matcher-name") or "",
                "extracted_results": [redact_sensitive_text(str(x)) for x in (item.get("extracted-results") or [])[:5]],
                "poc_curl": redact_sensitive_text(str(item.get("curl-command") or ""))[:500],
            }
        )

    return {
        "tool": "run_nuclei_scan",
        "status": "ok",
        "target_url": url,
        "findings_count": len(findings),
        "findings": findings[:50],
    }


def _append_query_param(url: str, key: str, value: str) -> str:
    parsed = urlparse(url)
    q = dict(parse_qsl(parsed.query, keep_blank_values=True))
    q[key] = value
    return urlunparse(parsed._replace(query=urlencode(q)))


def run_injection_probe(
    target_url: str,
    mode: str = "xss",
    params: Optional[List[str]] = None,
    program_handle: str = "",
    timeout: int = 120,
) -> Dict[str, Any]:
    """
    Category-specific injection probing:
      - `xss`: Dalfox JSON scan (or lightweight canary reflection check if missing)
      - `sqli`: SQLmap confirmation (strictly requires `active_fuzz` OR `ARCHRECON_ALLOW_SQLMAP=1`)
      - `ssti`: Safe arithmetic template canary (`{{191*193}}` -> checks for `36863` diff)
      - `open_redirect`: Checks Location redirect target against harmless canary domain
    """
    url = (target_url or "").strip()
    mode_l = (mode or "xss").strip().lower()
    if not url or not url.startswith(("http://", "https://")):
        return {"tool": "run_injection_probe", "status": "error", "error": "Valid http(s) target_url required"}

    required_action = "active_fuzz" if mode_l == "sqli" else "workflow_probe"
    ok, gate_or_err, eff_rps = _check_scope_and_gate("run_injection_probe", required_action, url, program_handle)
    if not ok:
        if mode_l == "sqli" and os.environ.get("ARCHRECON_ALLOW_SQLMAP", "").strip() == "1":
            # Respect forbidden/OOS strictly even with ARCHRECON_ALLOW_SQLMAP
            ok2, gate2, eff_rps = _check_scope_and_gate("run_injection_probe", "deepdive_read", url, program_handle)
            if not ok2:
                return gate2  # type: ignore[return-value]
        else:
            return gate_or_err  # type: ignore[return-value]

    test_params = list(params or [])
    if not test_params:
        parsed_q = [k for k, _v in parse_qsl(urlparse(url).query, keep_blank_values=True)]
        if parsed_q:
            test_params = parsed_q[:6]
        else:
            base_defaults = ["q", "id", "redirect", "url"]
            extra_idor = load_archhunter_wordlist("idor_parameters_wordlist.txt", limit=6)
            test_params = base_defaults + [p for p in extra_idor if p not in base_defaults]

    if mode_l == "sqli":
        sqlmap_bin = shutil.which("sqlmap")
        if not sqlmap_bin:
            return {"tool": "run_injection_probe", "status": "unavailable", "mode": "sqli", "error": "sqlmap not installed"}
        delay_s = max(0.35, 1.0 / max(eff_rps, 0.2))
        cmd = [
            sqlmap_bin, "-u", url, "--batch", "--level=1", "--risk=1", "--smart",
            "--disable-coloring", "--delay", f"{delay_s:.2f}",
        ]
        if params:
            cmd.extend(["-p", ",".join(params[:6])])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(20, min(int(timeout or 120), 240)))
            out_txt = redact_sensitive_text(proc.stdout or "")
            vulnerable = ("is vulnerable" in out_txt.lower()) or ("sqlmap identified the following injection point" in out_txt.lower())
            return {
                "tool": "run_injection_probe",
                "mode": "sqli",
                "status": "ok",
                "vulnerable": vulnerable,
                "evidence_tail": out_txt[-2000:],
            }
        except subprocess.TimeoutExpired:
            return {"tool": "run_injection_probe", "mode": "sqli", "status": "timeout"}

    if mode_l == "xss":
        dalfox_bin = shutil.which("dalfox")
        if dalfox_bin:
            delay_ms = max(200, int(round(1000.0 / max(eff_rps, 0.2))))
            cmd = [dalfox_bin, "url", url, "--format", "json", "--silence", "--no-color", "--delay", str(delay_ms), "--worker", "2"]
            if params:
                for p in params[:6]:
                    cmd.extend(["-p", str(p)])
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(20, min(int(timeout or 120), 240)))
                findings: List[Dict[str, Any]] = []
                for line in (proc.stdout or "").splitlines():
                    s = line.strip()
                    if s.startswith("{"):
                        try:
                            findings.append(json.loads(redact_sensitive_text(s)))
                        except Exception:
                            pass
                return {
                    "tool": "run_injection_probe",
                    "mode": "xss",
                    "status": "ok",
                    "findings_count": len(findings),
                    "findings": findings[:25],
                }
            except subprocess.TimeoutExpired:
                return {"tool": "run_injection_probe", "mode": "xss", "status": "timeout"}

        # Reflection canary fallback when dalfox isn't installed locally
        canary = "archrecon_xss_9182"
        hits = []
        delay = max(0.35, 1.0 / max(eff_rps, 0.2))
        for i, p in enumerate(test_params[:4]):
            if i > 0:
                time.sleep(delay)
            probe_url = _append_query_param(url, p, canary)
            try:
                r = stealth_get(probe_url, requests_fn=requests.get, timeout=8, allow_redirects=False)
                if canary in (r.text or ""):
                    hits.append({"param": p, "probe_url": probe_url, "status": r.status_code, "reflected": True})
            except Exception:
                continue
        return {"tool": "run_injection_probe", "mode": "xss_canary_fallback", "status": "ok", "reflections": hits}

    if mode_l == "ssti":
        hits = []
        delay = max(0.35, 1.0 / max(eff_rps, 0.2))
        try:
            base_body = stealth_get(url, requests_fn=requests.get, timeout=8, allow_redirects=False).text or ""
        except Exception:
            base_body = ""
        for idx, p in enumerate(test_params[:4]):
            for expr in ("{{191*193}}", "${191*193}"):
                if idx > 0:
                    time.sleep(delay)
                probe_url = _append_query_param(url, p, expr)
                try:
                    r = stealth_get(probe_url, requests_fn=requests.get, timeout=8, allow_redirects=False)
                    if "36863" in (r.text or "") and "36863" not in base_body:
                        hits.append({"param": p, "payload": expr, "probe_url": probe_url, "status": r.status_code, "evaluated": "36863"})
                except Exception:
                    continue
        return {"tool": "run_injection_probe", "mode": "ssti", "status": "ok", "findings": hits, "findings_count": len(hits)}

    if mode_l == "open_redirect":
        hits = []
        delay = max(0.35, 1.0 / max(eff_rps, 0.2))
        canary_dest = "https://archrecon-redirect-canary.invalid/cb"
        for idx, p in enumerate(test_params[:5]):
            if idx > 0:
                time.sleep(delay)
            probe_url = _append_query_param(url, p, canary_dest)
            try:
                r = stealth_get(probe_url, requests_fn=requests.get, timeout=8, allow_redirects=False)
                loc = r.headers.get("Location") or r.headers.get("location") or ""
                if 300 <= r.status_code < 400 and "archrecon-redirect-canary.invalid" in loc:
                    hits.append({"param": p, "probe_url": probe_url, "status": r.status_code, "location": loc})
            except Exception:
                continue
        return {"tool": "run_injection_probe", "mode": "open_redirect", "status": "ok", "findings": hits, "findings_count": len(hits)}

    return {"tool": "run_injection_probe", "status": "error", "error": f"Unsupported injection mode: {mode}"}


def oob_interact_probe(
    target_url: str,
    param_name: str = "url",
    method: str = "GET",
    header_name: str = "",
    program_handle: str = "",
    wait_seconds: int = 5,
    oob_domain: str = "",
) -> Dict[str, Any]:
    """
    Inject an Interactsh OOB callback URL into a query param, JSON body, or header
    (e.g. for blind SSRF / blind XXE / Host header injection) and poll DNS/HTTP interactions.
    """
    url = (target_url or "").strip()
    if not url or not url.startswith(("http://", "https://")):
        return {"tool": "oob_interact_probe", "status": "error", "error": "Valid http(s) target_url required"}

    ok, _gate, _rps = _check_scope_and_gate("oob_interact_probe", "workflow_probe", url, program_handle)
    if not ok:
        return _gate  # type: ignore[return-value]

    supplied_domain = (oob_domain or os.environ.get("ARCHRECON_OOB_DOMAIN", "")).strip()
    interactsh_bin = shutil.which("interactsh-client")

    if not supplied_domain and not interactsh_bin:
        return {
            "tool": "oob_interact_probe",
            "status": "unavailable",
            "error": "Neither interactsh-client nor ARCHRECON_OOB_DOMAIN is available",
        }

    if supplied_domain:
        cb_url = f"https://{supplied_domain}/archrecon-oob"
        probe_info = _send_oob_trigger(url, cb_url, param_name=param_name, method=method, header_name=header_name)
        return {
            "tool": "oob_interact_probe",
            "status": "ok",
            "oob_domain": supplied_domain,
            "callback_url": cb_url,
            "probe_response": probe_info,
            "interactions": [],
            "note": "Custom oob_domain used; inspect external collaborator logs for callbacks.",
        }

    # Managed short-lived interactsh-client session
    proc = subprocess.Popen(
        [interactsh_bin, "-json", "-v", "-poll-interval", "2"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    assigned_domain = ""
    interactions: List[Dict[str, Any]] = []
    try:
        start = time.monotonic()
        while time.monotonic() - start < 8.0 and proc.stdout:
            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    break
                continue
            s = line.strip()
            if ".oast." in s or ".interact.sh" in s or "oast." in s:
                for tok in s.replace('"', " ").split():
                    if ".oast." in tok or ".interact.sh" in tok:
                        assigned_domain = tok.strip(".,:;[]()<>")
                        break
            if assigned_domain:
                break

        if not assigned_domain:
            return {"tool": "oob_interact_probe", "status": "error", "error": "Failed to acquire interactsh OOB domain"}

        cb_url = f"https://{assigned_domain}/archrecon-oob"
        probe_info = _send_oob_trigger(url, cb_url, param_name=param_name, method=method, header_name=header_name)

        poll_end = time.monotonic() + max(2, min(int(wait_seconds or 5), 15))
        while time.monotonic() < poll_end and proc.stdout:
            line = proc.stdout.readline()
            if not line:
                time.sleep(0.3)
                continue
            s = line.strip()
            if s.startswith("{"):
                try:
                    ev = json.loads(redact_sensitive_text(s))
                    if ev.get("protocol") or ev.get("unique-id"):
                        interactions.append(
                            {
                                "protocol": ev.get("protocol"),
                                "remote_address": ev.get("remote-address"),
                                "full_id": ev.get("full-id"),
                                "timestamp": ev.get("timestamp"),
                            }
                        )
                except Exception:
                    pass

        return {
            "tool": "oob_interact_probe",
            "status": "ok",
            "oob_domain": assigned_domain,
            "callback_url": cb_url,
            "probe_response": probe_info,
            "interactions_count": len(interactions),
            "interactions": interactions,
        }
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def _send_oob_trigger(url: str, cb_url: str, param_name: str, method: str, header_name: str) -> Dict[str, Any]:
    hdrs = {"User-Agent": "ArchRecon-OOB/1.0"}
    target = url
    body = None
    m = (method or "GET").upper()
    if header_name:
        hdrs[header_name] = urlparse(cb_url).hostname or cb_url
    elif m in ("POST", "PUT", "PATCH"):
        body = {param_name or "url": cb_url}
    else:
        target = _append_query_param(url, param_name or "url", cb_url)
    try:
        r = stealth_request(m, target, requests_fn=requests.request, headers=hdrs, json=body, timeout=8, allow_redirects=False)
        return {"url": target, "method": m, "status": r.status_code, "length": len(r.content or b"")}
    except Exception as exc:
        return {"url": target, "method": m, "error": str(exc)[:150]}


def _b64url_decode(seg: str) -> bytes:
    pad = "=" * ((4 - len(seg) % 4) % 4)
    return base64.urlsafe_b64decode(seg + pad)


def audit_auth_jwt(
    token: str = "",
    target_url: str = "",
    program_handle: str = "",
) -> Dict[str, Any]:
    """
    Analyze a JWT (header/claims, alg:none susceptibility, weak HMAC secret check,
    kid/jku/x5u risks) and optionally inspect live target auth endpoint characteristics.
    """
    issues: List[Dict[str, Any]] = []
    jwt_info: Dict[str, Any] = {}

    tok = (token or "").strip()
    if tok.lower().startswith("bearer "):
        tok = tok[7:].strip()

    if tok:
        parts = tok.split(".")
        if len(parts) != 3:
            return {"tool": "audit_auth_jwt", "status": "error", "error": "Invalid JWT format (expected 3 dot-separated segments)"}
        try:
            hdr = json.loads(_b64url_decode(parts[0]).decode("utf-8", errors="replace"))
            claims = json.loads(_b64url_decode(parts[1]).decode("utf-8", errors="replace"))
        except Exception as exc:
            return {"tool": "audit_auth_jwt", "status": "error", "error": f"Failed to decode JWT: {exc}"}

        alg = str(hdr.get("alg") or "").upper()
        jwt_info = {
            "header": hdr,
            "claims": json.loads(redact_sensitive_text(json.dumps(claims))),
            "expired": isinstance(claims.get("exp"), (int, float)) and claims["exp"] < time.time(),
        }

        if alg in ("NONE", ""):
            issues.append({"severity": "HIGH", "type": "jwt_alg_none", "detail": "Token uses unsigned alg=none"})
        if "exp" not in claims:
            issues.append({"severity": "LOW", "type": "jwt_missing_exp", "detail": "JWT payload has no `exp` expiration claim"})
        kid = str(hdr.get("kid") or "")
        if kid and any(x in kid for x in ("../", ";", "'", "\"", "|")):
            issues.append({"severity": "HIGH", "type": "jwt_suspicious_kid", "detail": f"Potentially injectable kid header: {kid}"})
        for url_hdr in ("jku", "x5u"):
            if hdr.get(url_hdr):
                issues.append({"severity": "MEDIUM", "type": f"jwt_{url_hdr}_present", "detail": f"External key URL `{url_hdr}`={hdr[url_hdr]}"})

        if alg in ("HS256", "HS384", "HS512"):
            digest_fn = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
            signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
            try:
                sig_bytes = _b64url_decode(parts[2])
                for candidate in _WEAK_JWT_SECRETS:
                    mac = hmac.new(candidate.encode("utf-8"), signing_input, digest_fn).digest()
                    if hmac.compare_digest(mac, sig_bytes):
                        issues.append(
                            {
                                "severity": "CRITICAL",
                                "type": "jwt_weak_hmac_secret",
                                "detail": f"Token signed with weak HMAC secret (`{candidate}`)",
                            }
                        )
                        break
            except Exception:
                pass

    live_checks: Dict[str, Any] = {}
    if target_url:
        ok, _gate, _rps = _check_scope_and_gate("audit_auth_jwt", "workflow_probe", target_url, program_handle)
        if not ok:
            return _gate  # type: ignore[return-value]
        try:
            # Test alg:none acceptance if token was supplied
            if tok and len(tok.split(".")) == 3:
                p_body = tok.split(".")[1]
                none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode("ascii").rstrip("=")
                forged = f"{none_hdr}.{p_body}."
                r_unauth = stealth_get(target_url, requests_fn=requests.get, timeout=8, allow_redirects=False)
                r_orig = stealth_get(target_url, requests_fn=requests.get, headers={"Authorization": f"Bearer {tok}"}, timeout=8, allow_redirects=False)
                r_none = stealth_get(target_url, requests_fn=requests.get, headers={"Authorization": f"Bearer {forged}"}, timeout=8, allow_redirects=False)
                accepted = (
                    r_none.status_code in (200, 201, 204)
                    and r_unauth.status_code in (401, 403)
                )
                live_checks["alg_none_probe"] = {
                    "unauth_status": r_unauth.status_code,
                    "orig_status": r_orig.status_code,
                    "forged_status": r_none.status_code,
                    "accepted": accepted,
                }
                if live_checks["alg_none_probe"]["accepted"]:
                    issues.append({"severity": "CRITICAL", "type": "jwt_alg_none_accepted_live", "detail": f"Server returned {r_none.status_code} for forged alg=none token"})
        except Exception as exc:
            live_checks["error"] = str(exc)[:150]

    return {
        "tool": "audit_auth_jwt",
        "status": "ok",
        "jwt": jwt_info,
        "issues": issues,
        "issues_count": len(issues),
        "live_checks": live_checks,
    }


def audit_idor_mass_assignment(
    target_url: str,
    params: Optional[List[str]] = None,
    mass_fields: Optional[List[str]] = None,
    program_handle: str = "",
    param_limit: int = 8,
    field_limit: int = 12,
    priv_headers: Optional[Dict[str, str]] = None,
    secondary_headers: Optional[Dict[str, str]] = None,
    canary_markers: Optional[List[str]] = None,
    http_method: str = "GET",
    json_body: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Audit an endpoint using ArchHunter IDOR/BOLA parameter and mass-assignment
    wordlists plus optional Three-State cross-identity Authz-ExeC differential verification.
    """
    url = (target_url or "").strip()
    if not url or not url.startswith(("http://", "https://")):
        return {"tool": "audit_idor_mass_assignment", "status": "error", "error": "Valid http(s) target_url required"}

    ok, gate_or_err, eff_rps = _check_scope_and_gate("audit_idor_mass_assignment", "workflow_probe", url, program_handle)
    if not ok:
        return gate_or_err  # type: ignore[return-value]

    idor_params = list(params or []) or load_archhunter_wordlist("idor_parameters_wordlist.txt", limit=max(1, param_limit))
    mass_candidates = list(mass_fields or []) or load_archhunter_wordlist(
        "mass_assignment_parameters.txt", limit=max(1, field_limit)
    )

    method_u = (http_method or "GET").strip().upper()
    if method_u not in ("GET", "POST", "HEAD"):
        method_u = "GET"

    req_kwargs: Dict[str, Any] = {"timeout": 8, "allow_redirects": False}
    if json_body is not None and method_u == "POST":
        req_kwargs["json"] = json_body

    if not (priv_headers and secondary_headers):
        import common as _cm
        from urllib.parse import urlsplit as _urlsplit
        parsed_host = (_urlsplit(url).hostname or "").lower()
        auto_a, auto_b = _cm.auth_pair_for(program_handle, parsed_host)
        if not priv_headers and auto_a:
            priv_headers = auto_a
        if not secondary_headers and auto_b:
            secondary_headers = auto_b

    three_state_res: Optional[Dict[str, Any]] = None
    differentials: List[Dict[str, Any]] = []
    if priv_headers and secondary_headers:
        from ai.oracle_verifier import AuthzVerdict, verify_three_state_authz

        try:
            resp_a = stealth_request(method_u, url, requests_fn=requests.request, headers=priv_headers, **req_kwargs)
            resp_b = stealth_request(method_u, url, requests_fn=requests.request, headers=secondary_headers, **req_kwargs)
            resp_c = stealth_request(method_u, url, requests_fn=requests.request, headers={}, **req_kwargs)
            dec = verify_three_state_authz(resp_a, resp_b, resp_c, canary_markers=canary_markers)
            three_state_res = {
                "verdict": dec.verdict.value,
                "confidence": dec.confidence,
                "reasons": dec.reasons,
                "json_key_similarity": dec.json_key_similarity,
                "body_similarity": dec.body_similarity,
                "canary_hit": dec.canary_hit,
                "statuses": {"priv": resp_a.status_code, "secondary": resp_b.status_code, "unauth": resp_c.status_code},
            }
            if dec.verdict == AuthzVerdict.BYPASSED:
                differentials.append({
                    "mode": "three_state_authz",
                    "verdict": dec.verdict.value,
                    "confidence": dec.confidence,
                    "reasons": dec.reasons,
                    "canary_hit": dec.canary_hit,
                })
        except Exception as exc:
            three_state_res = {"verdict": "error", "error": redact_sensitive_text(str(exc))}

    try:
        base_resp = stealth_get(url, requests_fn=requests.get, timeout=8, allow_redirects=False)
        base_status = base_resp.status_code
        base_len = len(base_resp.text or "")
    except Exception as exc:
        return {"tool": "audit_idor_mass_assignment", "status": "error", "error": redact_sensitive_text(str(exc))}

    delay = max(0.25, 1.0 / max(eff_rps, 0.2))
    for idx, p in enumerate(idor_params[: max(1, param_limit)]):
        if idx > 0:
            time.sleep(delay)
        try:
            r1 = stealth_get(_append_query_param(url, p, "1"), requests_fn=requests.get, timeout=8, allow_redirects=False)
            r2 = stealth_get(_append_query_param(url, p, "9999999"), requests_fn=requests.get, timeout=8, allow_redirects=False)
        except Exception:
            continue
        len1, len2 = len(r1.text or ""), len(r2.text or "")
        if r1.status_code != r2.status_code or (abs(len1 - len2) > 80 and (r1.status_code != base_status or abs(len1 - base_len) > 80)):
            differentials.append({
                "param": p,
                "status_1": r1.status_code,
                "status_9999999": r2.status_code,
                "len_diff": abs(len1 - len2),
            })

    out: Dict[str, Any] = {
        "tool": "audit_idor_mass_assignment",
        "status": "ok",
        "target_url": url,
        "baseline_status": base_status,
        "tested_idor_params": idor_params[: max(1, param_limit)],
        "mass_assignment_candidates": mass_candidates[: max(1, field_limit)],
        "differentials": differentials,
        "findings_count": len(differentials),
    }
    if three_state_res is not None:
        out["three_state_authz"] = three_state_res
    return out
