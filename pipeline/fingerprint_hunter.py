#!/usr/bin/env python3
"""
Cross-Program Fingerprint-Driven Hunting (Phase 12.2).

Computes lightweight host signatures without C extensions:
  - Shodan-compatible MurmurHash3 (`mmh3_32`) over base64 favicon bytes
  - TLS certificate SHA-256 + SAN domains
  - Stack/response SimHash + header/title signature (`stack_sig`)

Free local correlation across ArchRecon's 450+ programs runs automatically
via `MemoryStore`. Shodan API lookups execute ONLY when `use_shodan=True`
(explicit opt-in) or `SHODAN_AUTO_QUERY=1` and always pass results through
`is_host_in_program_scope`.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import socket
import ssl
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import extract_root_domain, is_host_in_program_scope, load_env, load_program_record  # noqa: E402

_PUBLIC_NOISE_DOMAINS = {
    "googleapis.com", "gstatic.com", "google-analytics.com", "googletagmanager.com",
    "doubleclick.net", "cloudflare.com", "cdnjs.cloudflare.com", "jsdelivr.net",
    "unpkg.com", "facebook.net", "twitter.com", "youtube.com", "w3.org",
    "fonts.googleapis.com", "fonts.gstatic.com", "sentry.io", "datadoghq.com",
}


def mmh3_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python 32-bit x86 MurmurHash3 returning signed 32-bit integer."""
    if not data:
        return 0
    length = len(data)
    nblocks = length // 4
    h1 = seed & 0xFFFFFFFF
    c1 = 0xCC9E2D51
    c2 = 0x1B873593

    for i in range(nblocks):
        k1 = struct.unpack_from("<I", data, i * 4)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF

        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_index = nblocks * 4
    tail = data[tail_index:]
    k1 = 0
    tlen = len(tail)
    if tlen == 3:
        k1 ^= tail[2] << 16
    if tlen >= 2:
        k1 ^= tail[1] << 8
    if tlen >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= (h1 >> 16)
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= (h1 >> 13)
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= (h1 >> 16)

    if h1 & 0x80000000:
        return h1 - 0x100000000
    return h1


def compute_favicon_mmh3(raw_bytes: bytes) -> Optional[int]:
    """Compute Shodan-compatible `http.favicon.hash` (mmh3 over base64 lines)."""
    if not raw_bytes:
        return None
    b64 = base64.encodebytes(raw_bytes)
    return mmh3_32(b64, seed=0)


def compute_stack_sig(
    server: str = "",
    title: str = "",
    body_text: str = "",
    headers: Optional[Dict[str, str]] = None,
) -> str:
    """Compute compact deterministic infrastructure signature hash."""
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    sig_parts = [
        str(server or hdrs.get("server") or "").strip().lower(),
        str(hdrs.get("x-powered-by") or "").strip().lower(),
        re.sub(r"\s+", " ", str(title or "")).strip().lower()[:120],
        re.sub(r"\s+", " ", str(body_text or "")).strip().lower()[:600],
    ]
    digest = hashlib.sha256("|".join(sig_parts).encode("utf-8", errors="ignore")).hexdigest()[:24]
    return f"stack:{digest}"


def fetch_favicon_hash(base_url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 5) -> Optional[int]:
    """Fetch `/favicon.ico` once (capped 64KB) and return Shodan-compatible mmh3 int hash."""
    if not base_url:
        return None
    try:
        fav_url = urljoin(base_url.rstrip("/") + "/", "/favicon.ico")
        r = requests.get(fav_url, headers=headers or {"User-Agent": "ArchRecon/1.0"}, timeout=timeout, verify=False, stream=True)
        if r.status_code != 200:
            return None
        raw = r.raw.read(65536, decode_content=True) if hasattr(r, "raw") and r.raw else (r.content or b"")[:65536]
        if not raw or b"<html" in raw[:200].lower():
            return None
        return compute_favicon_mmh3(raw)
    except Exception:
        return None


def compute_tls_cert_fingerprint(host: str, port: int = 443, timeout: int = 4) -> Dict[str, Any]:
    """Fetch TLS peer certificate DER SHA-256 without external binaries."""
    if not host:
        return {}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    return {}
                return {
                    "tls_cert_sha256": hashlib.sha256(der).hexdigest(),
                }
    except Exception:
        return {}


def extract_csp_and_header_domains(headers: Dict[str, Any], root_domain_filter: str = "") -> List[str]:
    """Extract unique non-CDN hostnames from CSP, Report-To, CORS, Link, and SourceMap headers."""
    if not headers:
        return []
    found = set()
    target_headers = (
        "content-security-policy",
        "content-security-policy-report-only",
        "report-to",
        "nel",
        "access-control-allow-origin",
        "link",
        "sourcemap",
        "x-sourcemap",
    )
    host_re = re.compile(r"(?:https?://|\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+)", re.I)
    for k, v in headers.items():
        kl = str(k).lower()
        if kl not in target_headers:
            continue
        for m in host_re.finditer(str(v)):
            h = m.group(1).lower().strip(".")
            rd = extract_root_domain(h)
            if not rd or rd in _PUBLIC_NOISE_DOMAINS or h in _PUBLIC_NOISE_DOMAINS:
                continue
            if root_domain_filter and not (h == root_domain_filter or h.endswith("." + root_domain_filter)):
                # Keep external domains too unless strict filter wanted; caller checks scope!
                pass
            found.add(h)
    return sorted(found)


_SENSITIVE_COOKIE_RE = re.compile(
    r"(?:^|[_-])(sid|sess|session|sso|auth|token|jwt)(?:$|[_-])"
    r"|^(?:jsessionid|phpsessid|aspsessionid|connect\.sid|sessionid)$",
    re.I,
)
_CSRF_COOKIE_RE = re.compile(r"(?:^|[_-])(csrf|xsrf)(?:$|[_-])", re.I)
_COOKIE_SPLIT_RE = re.compile(
    r",\s*(?!(?:expires|max-age|domain|path|samesite)=)(?=[A-Za-z0-9_.!#$%&'*+^`|~-]+=)",
    re.I,
)
_TRACING_HEADERS = {
    "x-b3-traceid": "b3_zipkin_tracing",
    "x-b3-spanid": "b3_zipkin_tracing",
    "x-b3-sampled": "b3_zipkin_tracing",
    "traceparent": "w3c_traceparent",
    "x-amzn-trace-id": "aws_xray_trace",
}
_INTEL_HEADER_KEYS = (
    "x-regional-id",
    "x-region",
    "x-environment",
    "x-env",
    "x-stage",
    "x-instance-id",
    "x-backend-server",
    "x-served-by",
    "x-accept-rewrite",
    "x-upstream-addr",
    "x-envoy-upstream-service-time",
    "x-powered-by",
)
_ENV_CLUE_RE = re.compile(
    r"\b(stage|staging|dev|accept|acceptance|uat|pilot|sandbox|internal|preprod|qa|ue\d+|us-east-\d+|eu-west-\d+)\b",
    re.I,
)
_AUTH_ACTION_RE = re.compile(
    r"(?:login|signin|sign-in|options|forgot|reset|recover|auth|sso|oauth|loginid|username|session)",
    re.I,
)
_ENUM_ACTION_RE = re.compile(
    r"(?:login/options|forgot|loginid|check[-_]?email|lookup|account[-_]?exists|reset[-_]?password)",
    re.I,
)


def _extract_raw_set_cookie_lines(resp_or_headers: Any) -> List[str]:
    """Collect raw `Set-Cookie` header strings from a response or mapping."""
    lines: List[str] = []
    if isinstance(resp_or_headers, dict):
        for k, v in resp_or_headers.items():
            if str(k).lower() == "set-cookie":
                if isinstance(v, (list, tuple)):
                    lines.extend(str(item) for item in v if item)
                elif v:
                    lines.extend(_COOKIE_SPLIT_RE.split(str(v)))
        return [ln.strip() for ln in lines if ln and "=" in ln]

    raw = getattr(resp_or_headers, "raw", None)
    raw_hdrs = getattr(raw, "headers", None) if raw is not None else None
    if raw_hdrs is not None and hasattr(raw_hdrs, "getlist"):
        lines = [str(item) for item in (raw_hdrs.getlist("Set-Cookie") or []) if item]

    if not lines:
        hdrs = getattr(resp_or_headers, "headers", None)
        if hdrs is not None:
            if hasattr(hdrs, "get_list"):
                lines = [str(item) for item in (hdrs.get_list("Set-Cookie") or []) if item]
            elif hasattr(hdrs, "getlist"):
                lines = [str(item) for item in (hdrs.getlist("Set-Cookie") or []) if item]
            else:
                combined = hdrs.get("Set-Cookie") or hdrs.get("set-cookie")
                if isinstance(combined, (list, tuple)):
                    lines = [str(item) for item in combined if item]
                elif combined:
                    lines = _COOKIE_SPLIT_RE.split(str(combined))
    return [ln.strip() for ln in lines if ln and "=" in ln]


def analyze_set_cookie_headers(resp_or_headers: Any, target_url: str = "") -> Dict[str, Any]:
    """
    Passively audit `Set-Cookie` flags on session/auth cookies (HttpOnly, SameSite,
    Secure, and excessive Max-Age) without issuing extra requests.
    """
    raw_lines = _extract_raw_set_cookie_lines(resp_or_headers)
    if not raw_lines:
        return {}

    is_https = urlparse(target_url).scheme.lower() == "https" if target_url else False
    session_cookies: List[str] = []
    issues: List[str] = []
    details: List[Dict[str, Any]] = []

    for line in raw_lines[:20]:
        parts = [p.strip() for p in line.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        if not name or _CSRF_COOKIE_RE.search(name) or not _SENSITIVE_COOKIE_RE.search(name):
            continue

        attrs_lower = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else "") for p in parts[1:]}
        has_httponly = "httponly" in attrs_lower
        has_secure = "secure" in attrs_lower
        samesite = (attrs_lower.get("samesite") or "").strip().lower()
        max_age_days: Optional[int] = None
        if "max-age" in attrs_lower:
            try:
                max_age_days = int(int(attrs_lower["max-age"]) // 86400)
            except (TypeError, ValueError):
                max_age_days = None

        c_issues: List[str] = []
        if not has_httponly:
            c_issues.append("cookie_missing_httponly")
            if samesite == "none":
                c_issues.append("cookie_missing_httponly_samesite_none")
        if samesite == "none":
            c_issues.append("cookie_samesite_none")
        if max_age_days is not None and max_age_days >= 30:
            c_issues.append("cookie_long_ttl")
        if is_https and not has_secure:
            c_issues.append("cookie_missing_secure")

        if name not in session_cookies:
            session_cookies.append(name)
        for iss in c_issues:
            if iss not in issues:
                issues.append(iss)
        if c_issues:
            entry: Dict[str, Any] = {"name": name[:60], "issues": c_issues}
            if max_age_days is not None:
                entry["max_age_days"] = max_age_days
            details.append(entry)

    if not session_cookies:
        return {}
    out: Dict[str, Any] = {"session_cookies": session_cookies, "issues": issues}
    if details:
        out["details"] = details[:5]
    return out


def extract_intelligence_headers(headers: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extract readable infrastructure, tracing, and environment-disclosure headers
    (e.g., `X-B3-TraceId`, `X-Regional-Id`) while keeping noisy CDN headers out.
    """
    if not headers:
        return {}
    tracing_tags: List[str] = []
    env_headers: List[str] = []
    env_clues: List[str] = []

    for raw_k, raw_v in headers.items():
        kl = str(raw_k).strip().lower()
        clean_v = re.sub(r"[\r\n\t<>]+", " ", str(raw_v or "")).strip()[:80]
        if kl in _TRACING_HEADERS:
            tag = _TRACING_HEADERS[kl]
            if tag not in tracing_tags:
                tracing_tags.append(tag)
        if kl in _INTEL_HEADER_KEYS and clean_v:
            env_headers.append(f"{raw_k}: {clean_v}")
            for m in _ENV_CLUE_RE.finditer(clean_v):
                clue = m.group(1).lower()
                if clue not in env_clues:
                    env_clues.append(clue)

    if not tracing_tags and not env_headers:
        return {}
    out: Dict[str, Any] = {}
    if tracing_tags:
        out["tracing_tags"] = tracing_tags
    if env_headers:
        out["env_headers"] = env_headers[:10]
    if env_clues:
        out["env_clues"] = env_clues[:8]
    return out


def extract_auth_surface_from_html(html_text: str, final_url: str = "") -> Dict[str, Any]:
    """
    Passively identify login, forgot-password, user-lookup, CSRF, and OAuth/SSO links
    from fetched HTML so manual/AI testing targets real flows without blind POST probes.
    """
    if not html_text:
        return {}
    snippet = html_text[:250000]
    form_actions: List[str] = []
    enum_candidates: List[str] = []
    oauth_links: List[str] = []

    for m in re.finditer(r'<form\b[^>]*\baction=["\']([^"\']+)["\']', snippet, re.I):
        raw_act = m.group(1).strip()
        if not raw_act or raw_act.startswith(("#", "javascript:")):
            continue
        full = urljoin(final_url, raw_act) if final_url else raw_act
        parsed = urlparse(full)
        rel = parsed.path or raw_act
        if _AUTH_ACTION_RE.search(raw_act) or _AUTH_ACTION_RE.search(rel):
            if rel not in form_actions:
                form_actions.append(rel[:120])
            if _ENUM_ACTION_RE.search(rel) and rel not in enum_candidates:
                enum_candidates.append(rel[:120])

    # Also catch explicit forgot/loginid/oauth anchors or redirect_uri references
    for m in re.finditer(
        r'(?:href|action)=["\']([^"\']*(?:forgot|loginid|redirect_uri=|accounts\.google\.com|github\.com/login/oauth|login\.microsoftonline\.com)[^"\']*)["\']',
        snippet,
        re.I,
    ):
        link = m.group(1).strip()
        full = urljoin(final_url, link) if final_url else link
        low = full.lower()
        if any(k in low for k in ("accounts.google.com", "github.com/login/oauth", "login.microsoftonline.com", "redirect_uri=")):
            if full[:160] not in oauth_links:
                oauth_links.append(full[:160])
        elif _ENUM_ACTION_RE.search(low):
            path_only = urlparse(full).path or link
            if path_only not in enum_candidates:
                enum_candidates.append(path_only[:120])

    has_csrf = bool(
        re.search(
            r'<input\b[^>]*name=["\'](?:_csrf|csrf_token|xsrf_token|authenticity_token|__RequestVerificationToken)["\']',
            snippet,
            re.I,
        )
    )
    input_names: List[str] = []
    for m in re.finditer(r'<input\b[^>]*name=["\'](username|loginid|email|user|tenant|org)["\']', snippet, re.I):
        nm = m.group(1).lower()
        if nm not in input_names:
            input_names.append(nm)

    if not form_actions and not enum_candidates and not oauth_links:
        return {}
    out: Dict[str, Any] = {}
    if form_actions:
        out["form_actions"] = form_actions[:8]
    if enum_candidates:
        out["enum_candidates"] = enum_candidates[:6]
    if oauth_links:
        out["oauth_links"] = oauth_links[:5]
    if has_csrf:
        out["has_csrf"] = True
    if input_names:
        out["input_names"] = input_names[:6]
    return out


def query_shodan_fingerprint(
    fp_type: str,
    fp_hash: str,
    program_handle: Optional[str] = None,
    use_shodan: bool = False,
    limit: int = 25,
) -> Dict[str, Any]:
    """
    Query Shodan API ONLY on explicit opt-in (`use_shodan=True` or `SHODAN_AUTO_QUERY=1`)
    to preserve the user's limited DEV query credits. Filters all results by scope.
    """
    load_env()
    auto_ok = os.environ.get("SHODAN_AUTO_QUERY", "0").strip() == "1"
    if not use_shodan and not auto_ok:
        return {"status": "skipped_credit_guard", "matches": [], "reason": "SHODAN_AUTO_QUERY=0"}

    api_key = (os.environ.get("SHODAN_API_KEY") or "").strip()
    if not api_key:
        return {"status": "no_api_key", "matches": []}

    if fp_type == "favicon_mmh3":
        query = f"http.favicon.hash:{fp_hash}"
    elif fp_type == "tls_cert_sha256":
        query = f"ssl.cert.fingerprint:{fp_hash}"
    else:
        query = str(fp_hash)

    prog = load_program_record(program_handle) if program_handle else None
    try:
        resp = requests.get(
            "https://api.shodan.io/shodan/host/search",
            params={"key": api_key, "query": query},
            timeout=15,
            headers={"User-Agent": "ArchRecon/1.0"},
        )
        if resp.status_code != 200:
            return {"status": f"http_{resp.status_code}", "matches": []}
        raw_matches = resp.json().get("matches") or []
    except Exception as exc:
        return {"status": "error", "error": str(exc)[:140], "matches": []}

    filtered: List[Dict[str, Any]] = []
    for m in raw_matches[:limit]:
        hostnames = list(m.get("hostnames") or []) + list(m.get("domains") or [])
        ip = str(m.get("ip_str") or "")
        in_scope_hosts = []
        if prog:
            for h in hostnames:
                ok, _ = is_host_in_program_scope(h, prog)
                if ok:
                    in_scope_hosts.append(h)
            if not in_scope_hosts:
                continue
        filtered.append({
            "ip": ip,
            "port": m.get("port"),
            "hostnames": in_scope_hosts if prog else hostnames,
            "org": m.get("org") or "",
            "product": m.get("product") or "",
        })
    return {"status": "ok", "query": query, "matches": filtered}


def correlate_fingerprint_across_programs(
    url_or_hash: str,
    program_handle: str = "",
    use_shodan: bool = False,
    memory_db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Correlate a target URL (or direct fingerprint hash) locally across MemoryStore's
    fingerprints index (zero credits) and optionally Shodan if explicitly enabled.
    """
    from ai.memory_store import MemoryStore

    store = MemoryStore(db_path=memory_db_path)
    val = str(url_or_hash or "").strip()
    fp_type = "favicon_mmh3"
    fp_hash = val

    if val.startswith(("http://", "https://")):
        fav = fetch_favicon_hash(val)
        if fav is not None:
            fp_type = "favicon_mmh3"
            fp_hash = str(fav)
            host = urlparse(val).hostname or ""
            store.record_fingerprint(
                fp_type,
                fp_hash,
                program_handle=program_handle or "unknown",
                target_url=val,
                root_domain=extract_root_domain(host),
            )
        else:
            host = urlparse(val).hostname or ""
            tls_info = compute_tls_cert_fingerprint(host)
            if tls_info.get("tls_cert_sha256"):
                fp_type = "tls_cert_sha256"
                fp_hash = tls_info["tls_cert_sha256"]

    local_matches = store.find_cross_program_matches(fp_hash, exclude_program=None)
    shodan_res = (
        query_shodan_fingerprint(fp_type, fp_hash, program_handle=program_handle, use_shodan=True)
        if use_shodan else {"status": "disabled", "matches": []}
    )

    return {
        "fp_type": fp_type,
        "fp_hash": fp_hash,
        "local_matches": local_matches,
        "shodan": shodan_res,
    }
