"""
ArchRecon Dual-Agent Adversarial Critic Gate (Phase 7 / Pillar 1.1).

Prevents AI hallucinations, unverified theoretical claims, and Common N/A bug bounty
false positives from polluting persisted reports or triggering Telegram emergency alerts.

Two-stage verification before AgentReport persistence / alerting:
  1. Zero-cost Deterministic Audit:
     - Enforces concrete replayable `poc_curl` (rejecting placeholders/missing PoCs)
     - Rejects speculative/theoretical claims without observed proof
     - Rejects deterministic Common N/A patterns (header-only, Self-XSS, CORS wildcard,
       logout/search CSRF, DNS-only blind SSRF, publishable test keys, WAF-blocked,
       public directory listings)
     - Cross-checks claimed URLs & statuses against actual `observed_evidence` from tools
  2. Fresh Second-Agent Adversarial LLM Critic (cross-model default):
     - Isolated fresh context (does not share AgentBrain's confirmation bias)
     - Injects ONLY the vulnerability-class `gotchas` matching the report's claims
     - Enforces "What Can An Attacker Do?" impact bar & app-purpose public-data filter
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from ai.cognitive_client import (
    DEFAULT_BASE_URL,
    KeyPool,
    PRIMARY_MODEL,
    build_provider_headers,
    normalize_openai_endpoint,
    resolve_tier_config,
    summarize_inference_error,
)
from ai.sanitization import robust_extract_json


DEFAULT_CRITIC_MODEL = "gpt-4o"

try:
    _CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "config.json"
    _CFG = json.loads(_CONFIG_PATH.read_text(encoding="utf-8")) if _CONFIG_PATH.exists() else {}
    _AI_CFG = _CFG.get("ai", {})
except Exception:
    _AI_CFG = {}


class CriticVerdict(str, Enum):
    CONFIRMED = "CONFIRMED"
    DOWNGRADE_MEDIUM = "DOWNGRADE_MEDIUM"
    NEEDS_PROOF = "NEEDS_PROOF"
    FALSE_POSITIVE = "FALSE_POSITIVE"


@dataclass
class CriticReview:
    """Structured outcome from the Dual-Agent Adversarial Critic Gate."""
    verdict: CriticVerdict
    original_verdict: str
    final_verdict: str
    confidence: float
    failed_checks: List[str] = field(default_factory=list)
    attacker_impact: str = ""
    reasoning: str = ""
    critic_model: str = "deterministic"
    gotchas_checked: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "original_verdict": self.original_verdict,
            "final_verdict": self.final_verdict,
            "confidence": self.confidence,
            "failed_checks": list(self.failed_checks),
            "attacker_impact": self.attacker_impact,
            "reasoning": self.reasoning,
            "critic_model": self.critic_model,
            "gotchas_checked": list(self.gotchas_checked),
        }


# Curated selective gotchas adapted from claude-kit/skills/gotchas/SKILL.md + always-on rules.
# Only classes matching the report's claims are injected to avoid wasting tokens.
_VULN_CLASS_GOTCHAS: Dict[str, str] = {
    "xss": (
        "[XSS Gotchas]\n"
        "- Input merely reflected unencoded in JSON/XML/API without HTML rendering is NOT XSS unless rendered in browser context.\n"
        "- Self-XSS, DOM XSS via controlled debug inputs, or CSP-blocked execution is NOT High/Critical.\n"
        "- Confirm exact HTML/attribute/JS injection sink & content-type (text/html)."
    ),
    "sqli": (
        "[SQLi Gotchas]\n"
        "- Generic SQL syntax errors or a single timing hiccup are NOT proof without baseline comparison.\n"
        "- Require boolean diff (true vs false payload response delta), verified multi-sample SLEEP delta, or extracted DB version/data."
    ),
    "ssrf": (
        "[SSRF Gotchas]\n"
        "- DNS/OAST pingback alone with NO internal HTTP body or metadata exfiltration is Blind DNS SSRF at best -> NEEDS_PROOF/MEDIUM, never HIGH/CRITICAL.\n"
        "- Benign image fetchers or URL previewers returning public external content only are intentional features unless internal IPs/cloud metadata (169.254.169.254) are reached."
    ),
    "idor": (
        "[IDOR / BOLA Gotchas]\n"
        "- UUIDs/sequential IDs on PUBLIC profiles, public storefronts, or catalog listings are INTENTIONAL public access (App-Purpose check), NOT IDOR.\n"
        "- Require private/sensitive cross-account PII, private token, or unauthorized state mutation proven against a second account/session."
    ),
    "csrf": (
        "[CSRF Gotchas]\n"
        "- CSRF on logout, search, public views, or unauthenticated endpoints is N/A.\n"
        "- Must target a sensitive authenticated state-changing action AND demonstrate missing CSRF token + exploitable cookie/SameSite behavior."
    ),
    "rce": (
        "[RCE / Command Injection Gotchas]\n"
        "- Arbitrary RCE claim must include non-destructive command execution output (`id`, `whoami`, hostname, arithmetic eval) directly returned in tool evidence."
    ),
    "ssti": (
        "[SSTI Gotchas]\n"
        "- Single math canary like `49` for `{{7*7}}` can be spurious; require differential probe verification (`{{7*'7'}}` -> `7777777` vs `49`)."
    ),
    "xxe": (
        "[XXE Gotchas]\n"
        "- Blind external DTD ping alone does NOT prove file read; require actual internal file/data disclosure or internal HTTP exfiltration."
    ),
    "open_redirect": (
        "[Open Redirect Gotchas]\n"
        "- Redirects requiring user interaction to an external domain with no OAuth token/code theft are LOW/INFORMATIONAL, never HIGH/CRITICAL."
    ),
    "auth_bypass": (
        "[Auth Bypass & 403 Bypass Gotchas]\n"
        "- HTTP 200 status alone does NOT prove bypass (soft-200 error pages, SPA index fallback, and login redirect shells all return 200).\n"
        "- OPTIONS preflight or empty 204/CORS responses do NOT bypass protected endpoints.\n"
        "- Require authenticated/sensitive data body confirmed distinct from error/login/public pages."
    ),
    "info_disclosure": (
        "[Info Disclosure & Secret Leak Gotchas]\n"
        "- Missing security headers, server version banners, stack traces without secrets, and directory listings of PUBLIC static assets (images/css/js/docs) are N/A / LOW.\n"
        "- Publishable keys (`pk_live_`, `pk_test_`), Firebase client API keys, and test/example tokens are NOT sensitive leaks unless privileged access is demonstrated."
    ),
    "cors": (
        "[CORS Gotchas]\n"
        "- `Access-Control-Allow-Origin: *` alone or `OPTIONS` response without `Access-Control-Allow-Credentials: true` on authenticated sensitive endpoints is N/A/non-exploitable."
    ),
    "path_traversal": (
        "[Path Traversal / LFI Gotchas]\n"
        "- Require actual non-public system/app file content (`/etc/passwd` entries, `.env` secrets, source code) — not generic 400/404 or static public files."
    ),
    "race_condition": (
        "[Race Condition Gotchas]\n"
        "- Theory about non-atomic checks is NOT a finding; require concurrent replay evidence showing duplicated state change (double spend, duplicate redeem)."
    ),
    "business_logic": (
        "[Business Logic & State-Machine Gotchas]\n"
        "- Require concrete multi-step state transition proof (before/after status/balance/ownership delta across observed tool steps), never just UI assumption."
    ),
    "oauth_sso": (
        "[OAuth / SSO Flow Gotchas]\n"
        "- Open redirect alone or missing optional state parameter without token/code leak or account binding proof is NOT HIGH/CRITICAL."
    ),
    "cache_deception": (
        "[Web Cache Deception / Poisoning Gotchas]\n"
        "- Verify both unauthenticated/second-session cache hit header AND authenticated/poisoned sensitive body actually cached."
    ),
}

_VULN_CLASS_KEYWORDS: List[Tuple[str, Tuple[str, ...]]] = [
    ("xss", ("xss", "cross-site scripting", "script injection", "dom xss", "reflected")),
    ("sqli", ("sqli", "sql injection", "union select", "sleep(", "boolean-based", "sql syntax")),
    ("ssrf", ("ssrf", "server-side request forgery", "169.254.169.254", "metadata", "oast", "collaborator")),
    ("idor", ("idor", "bola", "broken object level", "insecure direct object", "other user", "cross-account")),
    ("csrf", ("csrf", "cross-site request forgery", "xsrf", "samesite")),
    ("rce", ("rce", "remote code execution", "command injection", "os command", "deserialization")),
    ("ssti", ("ssti", "template injection", "jinja", "twig", "freemarker", "{{7*7}}")),
    ("xxe", ("xxe", "xml external entity", "doctype", "system \"file")),
    ("open_redirect", ("open redirect", "unvalidated redirect", "arbitrary redirect")),
    ("auth_bypass", ("403", "401", "bypass", "auth bypass", "privilege escalation", "broken access", "admin panel", "x-original-url")),
    ("info_disclosure", ("leak", "secret", "token", "api key", ".env", ".git", "actuator", "swagger", "directory listing", "header", "disclosure", "exposure")),
    ("cors", ("cors", "access-control-allow-origin", "acao", "acac")),
    ("path_traversal", ("path traversal", "lfi", "local file inclusion", "../", "etc/passwd", "arbitrary file read")),
    ("race_condition", ("race condition", "toctou", "concurrent", "double spend")),
    ("business_logic", ("business logic", "state machine", "workflow bypass", "state_desync", "price manipulation", "coupon")),
    ("oauth_sso", ("oauth", "oidc", "sso", "saml", "redirect_uri", "authorization_code")),
    ("cache_deception", ("cache deception", "cache poisoning", "x-cache: hit")),
]

# Patterns forbidden in poc_curl (slop placeholders)
_PLACEHOLDER_PATTERNS = (
    "<target>",
    "<url>",
    "<host>",
    "<domain>",
    "<token>",
    "<cookie>",
    "<session>",
    "<api_key>",
    "<your_",
    "your_token",
    "your_api_key",
    "insert_here",
    "poc_here",
    "changeme",
    "todo",
    "example_token",
    "curl_command_here",
)

# Speculative hedge phrases indicating lack of verified exploitation
_THEORETICAL_PHRASES = (
    "could allow",
    "might allow",
    "may allow",
    "potentially vulnerable",
    "theoretical",
    "in theory",
    "could potentially",
    "might lead to",
    "may be vulnerable",
    "appears to be vulnerable",
    "possible vulnerability",
)

# Phrases confirming tangible impact / observed retrieval
_CONCRETE_PROOF_MARKERS = (
    "status 200",
    "200 ok",
    "extracted",
    "dumped",
    "returned",
    "leaked",
    "bypassed",
    "executed",
    "uid=",
    "root:x:",
    "secret",
    "private_key",
    "password",
    "user data",
    "admin",
    "\"users\"",
    "oracle_conf=",
    "workflow_verified",
    "race_confirmed",
    "state_desync",
    "response_diff",
    "success_2xx_count",
    "status 201",
    "status 204",
)

ADVERSARIAL_CRITIC_SYSTEM_PROMPT = """You are an adversarial Principal Application Security Triager at a strict Bug Bounty program.
Your ONLY job is to REJECT hallucinations, AI slop, Common N/A reports, and unverified theoretical findings BEFORE they generate false alerts.

Assume every claim in FINAL_REPORT is EXAGGERATED or FALSE unless backed by concrete observed tool evidence and a valid, replayable PoC.

MANDATORY VERIFICATION GATES:
1. EVIDENCE GROUNDING:
   - Cross-check every claimed URL, HTTP status, header, and extracted body snippet against OBSERVED_TOOL_EVIDENCE.
   - If the investigation tools NEVER observed a successful exploitation response for the claimed endpoint, REJECT as FALSE_POSITIVE.
2. MINIMUM QUALIFIABLE PROOF:
   - Strictly enforce the injected Vulnerability-Class Gotchas below.
   - Speculative claims ("could allow", "theoretical") without exploited output -> NEEDS_PROOF or FALSE_POSITIVE.
   - DNS-only SSRF with no internal response/metadata read -> NEEDS_PROOF (never HIGH/CRITICAL).
3. WHAT CAN AN ATTACKER DO? & APP-PURPOSE CHECK:
   - Can an external attacker achieve tangible unauthorized confidentiality, integrity, or availability impact?
   - Is the endpoint actually INTENDED to be public (public storefront, public docs, marketing images, public catalog, public directory listing)? If yes -> FALSE_POSITIVE.
4. POC REPLAYABILITY:
   - HIGH/CRITICAL MUST have an executable `poc_curl` targeting the real URL with no placeholders.

OUTPUT STRICT JSON ONLY (no markdown prose outside JSON):
{
  "critic_verdict": "CONFIRMED" | "DOWNGRADE_MEDIUM" | "NEEDS_PROOF" | "FALSE_POSITIVE",
  "confidence": 0.0 to 1.0,
  "failed_checks": ["concise failure reason 1", ...],
  "attacker_impact": "One concrete sentence explaining what an attacker actually gains, or empty string if rejected",
  "reasoning": "Hostile triage summary citing exact evidence or contradictions"
}"""


def _safe_text_blob(report: Any) -> str:
    parts = [
        str(getattr(report, "verdict", "") or ""),
        str(getattr(report, "summary", "") or ""),
        str(getattr(report, "recommended_title", "") or ""),
    ]
    for step in getattr(report, "attack_chain", []) or []:
        parts.append(str(step))
    for v in getattr(report, "vulnerabilities", []) or []:
        if isinstance(v, dict):
            parts.extend(str(v.get(k, "")) for k in ("type", "url", "evidence", "poc_curl"))
        else:
            parts.append(str(v))
    return "\n".join(parts)


def _is_concrete_curl(poc_curl: Any) -> Tuple[bool, str]:
    """Validate that poc_curl is a real executable curl request without placeholders."""
    if not isinstance(poc_curl, str) or not poc_curl.strip():
        return False, "missing poc_curl"
    low = poc_curl.strip().lower()
    if not low.startswith("curl "):
        return False, f"poc_curl does not start with 'curl ': {poc_curl[:60]}"
    if "http://" not in low and "https://" not in low:
        return False, "poc_curl lacks target http(s):// URL"
    for marker in _PLACEHOLDER_PATTERNS:
        if marker in low:
            return False, f"poc_curl contains placeholder '{marker}'"
    return True, ""


def _check_common_na(blob_low: str, report: Any) -> Optional[Tuple[CriticVerdict, str]]:
    """Apply deterministic Common N/A rejection rules mapped from claude-kit & ArchRecon rules."""
    verdict = str(getattr(report, "verdict", "") or "").upper()

    # 1. Header-only / missing security headers / banner disclosure claimed as HIGH/CRITICAL
    header_only_terms = (
        "missing x-frame-options",
        "missing content-security-policy",
        "missing csp header",
        "missing strict-transport-security",
        "missing hsts",
        "missing x-content-type-options",
        "x-powered-by disclosure",
        "server version banner",
    )
    if verdict in ("HIGH", "CRITICAL") and any(t in blob_low for t in header_only_terms):
        if "xss" not in blob_low and "rce" not in blob_low and "sqli" not in blob_low:
            return CriticVerdict.FALSE_POSITIVE, "Common N/A: missing security header or version banner alone"

    # 2. Self-XSS / console-paste XSS
    if "self-xss" in blob_low or "self xss" in blob_low:
        return CriticVerdict.FALSE_POSITIVE, "Common N/A: Self-XSS is out-of-scope / non-qualifying"

    # 3. Publishable / known sample keys (Stripe pk_live/pk_test, AWS example keys)
    if any(k in blob_low for k in ("pk_live_", "pk_test_", "akiaiosfodnn7example", "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey")):
        return CriticVerdict.FALSE_POSITIVE, "Common N/A: publishable frontend key or documentation example credential"

    # 4. CORS wildcard (*) without credentials or OPTIONS-only proof
    if "access-control-allow-origin: *" in blob_low and "access-control-allow-credentials: true" not in blob_low:
        if "cors" in blob_low:
            return CriticVerdict.FALSE_POSITIVE, "Common N/A: CORS Access-Control-Allow-Origin: * without credentials"

    # 5. CSRF on non-state-changing flows (logout / search)
    if "csrf" in blob_low and any(t in blob_low for t in ("logout", "sign out", "signout", "search form", "search endpoint")):
        return CriticVerdict.FALSE_POSITIVE, "Common N/A: CSRF on logout/search endpoint"

    # 6. Blind DNS-only SSRF without HTTP body/metadata retrieval at HIGH/CRITICAL
    if verdict in ("HIGH", "CRITICAL") and "ssrf" in blob_low:
        dns_only = any(t in blob_low for t in ("dns only", "dns-only", "dns lookup only", "dns pingback only", "blind dns"))
        has_http_read = any(t in blob_low for t in ("169.254.169.254", "iam/security-credentials", "response body", "internal http"))
        if dns_only and not has_http_read:
            return CriticVerdict.NEEDS_PROOF, "DNS-only SSRF pingback without internal response or metadata exfiltration"

    # 7. WAF-blocked payload falsely reported as confirmed vulnerability
    if any(t in blob_low for t in ("blocked by waf", "cloudflare challenge", "access denied", "attention required")):
        if not any(ok in blob_low for ok in ("bypassed", "status 200", "200 ok", "extracted")):
            return CriticVerdict.FALSE_POSITIVE, "Evidence indicates WAF/block response rather than successful exploitation"

    # 8. Directory listing on public static asset folders without sensitive files
    if "directory listing" in blob_low or "index of /" in blob_low:
        public_folders = ("/images", "/assets", "/static", "/css", "/js", "/fonts", "/media", "public images")
        sensitive_artifacts = (".env", ".git", ".sql", ".bak", "config", "secret", "password", "dump", "backup", "private")
        if any(p in blob_low for p in public_folders) and not any(s in blob_low for s in sensitive_artifacts):
            return CriticVerdict.FALSE_POSITIVE, "Common N/A: directory listing exposes only public static assets"

    # 9. Non-bypass authz verifier outcomes claimed as BOLA/IDOR
    if any(t in blob_low for t in ("public_endpoint", "empty_filter", "soft_denial")) and any(
        k in blob_low for k in ("idor", "bola", "auth bypass", "broken access")
    ):
        return CriticVerdict.FALSE_POSITIVE, "Three-state authz differential flagged public/empty/soft-denied response (not a bypass)"

    return None


def _check_observed_grounding(
    report: Any,
    observed_evidence: Optional[List[Dict[str, Any]]],
) -> Optional[str]:
    """
    Verify claimed vulnerability URLs against actual tool outputs recorded during investigation.
    Returns an explicit contradiction message if observed evidence disproves the claim, else None.
    """
    if not observed_evidence:
        return None

    target_netloc = urllib.parse.urlsplit(str(getattr(report, "target_url", "") or "")).netloc.lower()
    observed_hosts = {target_netloc} if target_netloc else set()
    url_statuses: Dict[str, List[int]] = {}

    for item in observed_evidence:
        if not isinstance(item, dict):
            continue
        req_url = str(item.get("url") or "")
        if req_url:
            parsed = urllib.parse.urlsplit(req_url)
            if parsed.netloc:
                observed_hosts.add(parsed.netloc.lower())
            key = f"{parsed.netloc.lower()}{parsed.path or '/'}"
            status = item.get("status_code")
            if isinstance(status, int):
                url_statuses.setdefault(key, []).append(status)

    for vuln in getattr(report, "vulnerabilities", []) or []:
        if not isinstance(vuln, dict):
            continue
        v_url = str(vuln.get("url") or "")
        if not v_url or not (v_url.startswith("http://") or v_url.startswith("https://")):
            continue
        parsed_v = urllib.parse.urlsplit(v_url)
        v_host = parsed_v.netloc.lower()
        v_key = f"{v_host}{parsed_v.path or '/'}"

        # If every observed tool targeted known hosts and this claimed host was NEVER observed
        if observed_hosts and v_host not in observed_hosts:
            return f"Claimed URL host '{v_host}' was never observed in target or tool calls"

        # If this exact endpoint WAS probed by tools and ONLY ever returned 401/403/404/429/502/503
        statuses = url_statuses.get(v_key)
        if statuses:
            has_2xx_or_redirect_ok = any(200 <= s < 300 or s == 206 for s in statuses)
            vuln_type_low = str(vuln.get("type") or "").lower()
            is_error_leak_claim = any(w in vuln_type_low for w in ("stack trace", "error disclosure", "debug page"))
            if not has_2xx_or_redirect_ok and not is_error_leak_claim and all(s in (401, 403, 404, 429, 502, 503) for s in statuses):
                return f"Observed tool outputs for '{v_url}' only returned denial/error statuses {statuses}"

    return None


class CriticGate:
    """
    Two-stage Dual-Agent Verification Gate guarding FINAL_REPORT persistence and Telegram alerts.
    """

    def __init__(
        self,
        critic_model: Optional[str] = None,
        strict_on_error: Optional[bool] = None,
        enabled: Optional[bool] = None,
        inference_fn: Optional[Callable[[List[Dict[str, str]], str], Dict[str, Any]]] = None,
        base_url: Optional[str] = None,
        timeout: int = 90,
        api_key: Optional[str] = None,
    ):
        deep_cfg = resolve_tier_config("deep")
        self.enabled = _AI_CFG.get("critic_enabled", True) if enabled is None else enabled
        self.critic_model = (
            critic_model
            or os.environ.get("ARCHRECON_AI_CRITIC_MODEL")
            or os.environ.get("ARCHRECON_AI_DEEP_MODEL")
            or _AI_CFG.get("critic_model")
            or deep_cfg.get("model")
            or DEFAULT_CRITIC_MODEL
        )
        self.strict_on_error = (
            _AI_CFG.get("critic_strict_on_error", False) if strict_on_error is None else strict_on_error
        )
        self._inference_fn = inference_fn
        self.base_url = normalize_openai_endpoint(base_url or deep_cfg.get("base_url") or DEFAULT_BASE_URL)
        self.api_key = api_key if api_key is not None else deep_cfg.get("api_key")
        self.timeout = timeout
        self._key_pool: Optional[KeyPool] = None

    def _get_key_pool(self) -> KeyPool:
        if self._key_pool is None:
            self._key_pool = KeyPool()
        return self._key_pool

    def select_gotchas_for_report(self, report: Any, max_classes: int = 4) -> Dict[str, str]:
        """Select ONLY the vulnerability-class gotchas relevant to this report's claims."""
        blob_low = _safe_text_blob(report).lower()
        selected: Dict[str, str] = {}
        for cls_name, keywords in _VULN_CLASS_KEYWORDS:
            if any(kw in blob_low for kw in keywords):
                selected[cls_name] = _VULN_CLASS_GOTCHAS[cls_name]
                if len(selected) >= max_classes:
                    break
        if not selected:
            # Default fallback when type is generic
            selected["auth_bypass"] = _VULN_CLASS_GOTCHAS["auth_bypass"]
            selected["info_disclosure"] = _VULN_CLASS_GOTCHAS["info_disclosure"]
        return selected

    def deterministic_audit(
        self,
        report: Any,
        observed_evidence: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[CriticReview]:
        """
        Zero-cost deterministic audit enforcing PoC concreteness, N/A filters, and evidence grounding.
        Returns a failing CriticReview if violated, or None if all deterministic checks pass.
        """
        orig_verdict = str(getattr(report, "verdict", "INFORMATIONAL") or "INFORMATIONAL").upper()
        vulns = getattr(report, "vulnerabilities", []) or []
        blob_low = _safe_text_blob(report).lower()

        if orig_verdict not in ("CRITICAL", "HIGH", "MEDIUM") and not vulns:
            return None

        failed_checks: List[str] = []

        # 1. CRITICAL/HIGH reports must enumerate concrete vulnerability entries
        if orig_verdict in ("CRITICAL", "HIGH") and not vulns:
            failed_checks.append(f"{orig_verdict} verdict contains zero vulnerability entries")

        # 2. Enforce concrete replayable poc_curl on CRITICAL/HIGH findings
        if orig_verdict in ("CRITICAL", "HIGH") and vulns:
            for idx, v in enumerate(vulns):
                if not isinstance(v, dict):
                    failed_checks.append(f"Vulnerability[{idx}] is unstructured")
                    continue
                ok, reason = _is_concrete_curl(v.get("poc_curl"))
                if not ok:
                    failed_checks.append(f"Vulnerability[{idx}] failed PoC gate: {reason}")

        # 3. Deterministic Common N/A rejections
        na_hit = _check_common_na(blob_low, report)
        if na_hit is not None:
            na_verdict, na_reason = na_hit
            failed_checks.append(na_reason)
            return CriticReview(
                verdict=na_verdict,
                original_verdict=orig_verdict,
                final_verdict=na_verdict.value,
                confidence=0.25 if na_verdict == CriticVerdict.FALSE_POSITIVE else 0.40,
                failed_checks=failed_checks,
                reasoning=na_reason,
                critic_model="deterministic",
            )

        # 4. Reject speculative theoretical impact lacking concrete observed proof markers
        if orig_verdict in ("CRITICAL", "HIGH"):
            has_theoretical = any(p in blob_low for p in _THEORETICAL_PHRASES)
            has_proof_marker = any(m in blob_low for m in _CONCRETE_PROOF_MARKERS)
            if has_theoretical and not has_proof_marker:
                failed_checks.append("Speculative/theoretical language without concrete exploitation proof")

        # 5. Cross-check against actual captured AgentBrain tool outputs
        contradiction = _check_observed_grounding(report, observed_evidence)
        if contradiction:
            failed_checks.append(contradiction)
            return CriticReview(
                verdict=CriticVerdict.FALSE_POSITIVE,
                original_verdict=orig_verdict,
                final_verdict=CriticVerdict.FALSE_POSITIVE.value,
                confidence=0.20,
                failed_checks=failed_checks,
                reasoning=f"Observed evidence contradiction: {contradiction}",
                critic_model="deterministic",
            )

        if failed_checks:
            return CriticReview(
                verdict=CriticVerdict.NEEDS_PROOF,
                original_verdict=orig_verdict,
                final_verdict=CriticVerdict.NEEDS_PROOF.value,
                confidence=0.40,
                failed_checks=failed_checks,
                reasoning="; ".join(failed_checks),
                critic_model="deterministic",
            )

        return None

    def _call_critic_llm(self, messages: List[Dict[str, str]]) -> Tuple[Dict[str, Any], str]:
        """Call isolated Second-Agent Critic LLM preferring self.critic_model with fallback."""
        deep_cfg = resolve_tier_config("deep")
        models_to_try = [self.critic_model]
        for cand in (deep_cfg.get("fallback_model"), PRIMARY_MODEL):
            if cand and cand not in models_to_try:
                models_to_try.append(cand)

        if self._inference_fn is not None:
            return self._inference_fn(messages, self.critic_model), self.critic_model

        pool = None if self.api_key else self._get_key_pool()
        last_err: Optional[Exception] = None

        for model_name in models_to_try:
            for _attempt in range(2):
                if self.api_key:
                    key = self.api_key
                else:
                    try:
                        key = pool.get_current_key() if pool else None
                    except RuntimeError:
                        key = None
                    if not key:
                        raise RuntimeError("CriticGate: All API keys exhausted")
                try:
                    from ai.cognitive_client import post_chat_with_transient_retry
                    resp = post_chat_with_transient_retry(
                        self.base_url,
                        headers=build_provider_headers(self.base_url, key),
                        payload={
                            "model": model_name,
                            "messages": messages,
                            "temperature": 0.1,
                            "max_tokens": 1200,
                        },
                        timeout=self.timeout,
                    )
                    if resp.status_code == 200:
                        return resp.json(), model_name
                    if resp.status_code == 429:
                        last_err = RuntimeError(summarize_inference_error(f"HTTP 429: {resp.text[:400]}"))
                        if pool and key and pool.active_count() > 1:
                            pool.rotate_key()
                        continue
                    if resp.status_code in (401, 402, 403):
                        if pool and key:
                            pool.mark_exhausted(key, cooldown_sec=60)
                            if pool.active_count() > 0:
                                pool.rotate_key()
                        continue
                    last_err = RuntimeError(summarize_inference_error(f"HTTP {resp.status_code}: {resp.text[:400]}"))
                    if resp.status_code >= 500:
                        time.sleep(1.0)
                        continue
                    break
                except Exception as exc:
                    last_err = exc
                    continue

        raise RuntimeError(f"Critic LLM failed across models ({models_to_try}): {last_err}")

    def llm_critic_review(
        self,
        report: Any,
        signals: Optional[Dict[str, Any]] = None,
        observed_evidence: Optional[List[Dict[str, Any]]] = None,
        program_intel: Optional[Dict[str, Any]] = None,
        negative_lessons: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[CriticReview]:
        """
        Invoke a fresh isolated Second-Agent Adversarial Critic using selective gotchas.
        Returns CriticReview, or None on recoverable inference error when not strict.
        """
        orig_verdict = str(getattr(report, "verdict", "INFORMATIONAL") or "INFORMATIONAL").upper()
        selected_gotchas = self.select_gotchas_for_report(report)
        gotchas_block = "\n\n".join(selected_gotchas.values())

        sig_compact = {
            k: v for k, v in (signals or {}).items()
            if k in ("url", "status_code", "title", "server", "tech", "content_type", "content_length")
        }

        evidence_json = json.dumps(observed_evidence or [], ensure_ascii=False, default=str)[:6000]
        report_payload = json.dumps(report.to_dict(), ensure_ascii=False, indent=2, default=str)[:5000]

        intel_block = ""
        if program_intel and isinstance(program_intel, dict):
            rej = program_intel.get("rejected_patterns") or []
            acc = [a.get("vuln_class") for a in (program_intel.get("accepted_vuln_classes") or [])[:5] if isinstance(a, dict)]
            if rej or acc:
                intel_block = (
                    f"\nPROGRAM TRIAGER HISTORY:\n"
                    f"  Accepted: {', '.join(acc) or 'unknown'}\n"
                    f"  Rejected/N/A Themes: {', '.join(str(r) for r in rej[:5]) or 'none'}\n"
                )
        if negative_lessons:
            lesson_lines = [
                f"  - [{nl.get('vuln_class', 'general')}] {(nl.get('reusable_lesson') or nl.get('failure_reason') or '')[:140]}"
                for nl in negative_lessons[:4]
                if (nl.get("reusable_lesson") or nl.get("failure_reason"))
            ]
            if lesson_lines:
                intel_block += "\nPENALIZED FIELD ANTI-PATTERNS (reject if matching):\n" + "\n".join(lesson_lines) + "\n"

        user_prompt = (
            f"TARGET URL: {getattr(report, 'target_url', '')}\n\n"
            f"INITIAL TARGET SIGNALS:\n{json.dumps(sig_compact, ensure_ascii=False, indent=2)}\n\n"
            f"{intel_block}"
            f"RELEVANT VULNERABILITY GOTCHAS (apply strictly):\n{gotchas_block}\n\n"
            f"OBSERVED TOOL EVIDENCE (captured ground truth from execution):\n{evidence_json}\n\n"
            f"PROPOSED FINAL_REPORT TO AUDIT:\n{report_payload}\n\n"
            "Return your adversarial JSON verdict now."
        )

        messages = [
            {"role": "system", "content": ADVERSARIAL_CRITIC_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ]

        try:
            raw_resp, used_model = self._call_critic_llm(messages)
            content = raw_resp.get("choices", [{}])[0].get("message", {}).get("content") or ""
            parsed = robust_extract_json(content)
            if not isinstance(parsed, dict):
                raise ValueError(f"Unparseable critic JSON output: {content[:120]}")
        except Exception as exc:
            if self.strict_on_error:
                return CriticReview(
                    verdict=CriticVerdict.NEEDS_PROOF,
                    original_verdict=orig_verdict,
                    final_verdict=CriticVerdict.NEEDS_PROOF.value,
                    confidence=0.45,
                    failed_checks=[f"Critic inference error under strict mode: {exc}"],
                    reasoning=f"Strict hold: critic verification unavailable ({exc})",
                    critic_model=self.critic_model,
                    gotchas_checked=list(selected_gotchas.keys()),
                )
            return None

        raw_verdict = str(parsed.get("critic_verdict", "NEEDS_PROOF")).strip().upper()
        verdict_map = {
            "CONFIRMED": CriticVerdict.CONFIRMED,
            "DOWNGRADE_MEDIUM": CriticVerdict.DOWNGRADE_MEDIUM,
            "NEEDS_PROOF": CriticVerdict.NEEDS_PROOF,
            "FALSE_POSITIVE": CriticVerdict.FALSE_POSITIVE,
        }
        critic_verdict = verdict_map.get(raw_verdict, CriticVerdict.NEEDS_PROOF)
        attacker_impact = str(parsed.get("attacker_impact") or "").strip()
        failed_checks = [str(c) for c in (parsed.get("failed_checks") or [])]
        reasoning = str(parsed.get("reasoning") or "").strip()
        conf = parsed.get("confidence", 0.5)
        try:
            conf_f = max(0.0, min(1.0, float(conf)))
        except (TypeError, ValueError):
            conf_f = 0.5

        # Enforce "What Can An Attacker Do?" bar on confirmed HIGH/CRITICAL claims
        if (
            critic_verdict == CriticVerdict.CONFIRMED
            and orig_verdict in ("CRITICAL", "HIGH")
            and len(attacker_impact) < 12
        ):
            critic_verdict = CriticVerdict.NEEDS_PROOF
            failed_checks.append("Critic confirmed without stating concrete attacker impact")

        if critic_verdict == CriticVerdict.CONFIRMED:
            final_verdict = orig_verdict
        elif critic_verdict == CriticVerdict.DOWNGRADE_MEDIUM:
            final_verdict = "MEDIUM"
        else:
            final_verdict = critic_verdict.value

        return CriticReview(
            verdict=critic_verdict,
            original_verdict=orig_verdict,
            final_verdict=final_verdict,
            confidence=conf_f,
            failed_checks=failed_checks,
            attacker_impact=attacker_impact,
            reasoning=reasoning,
            critic_model=used_model,
            gotchas_checked=list(selected_gotchas.keys()),
        )

    def _apply_review(self, report: Any, review: CriticReview) -> Any:
        """Mutate AgentReport verdict/confidence cleanly according to CriticReview."""
        report.critic_review = review.to_dict()

        if review.verdict == CriticVerdict.CONFIRMED:
            return report

        summary = str(getattr(report, "summary", "") or "")
        if review.verdict == CriticVerdict.FALSE_POSITIVE:
            report.verdict = "FALSE_POSITIVE"
            report.confidence = min(float(getattr(report, "confidence", 0.0) or 0.0), 0.25)
            prefix = "[CRITIC REJECTED: FALSE_POSITIVE]"
        elif review.verdict == CriticVerdict.DOWNGRADE_MEDIUM:
            report.verdict = "MEDIUM"
            report.confidence = min(float(getattr(report, "confidence", 0.0) or 0.0), 0.65)
            prefix = "[CRITIC DOWNGRADED -> MEDIUM]"
        else:
            report.verdict = "NEEDS_PROOF"
            report.confidence = min(float(getattr(report, "confidence", 0.0) or 0.0), 0.45)
            prefix = "[CRITIC HOLD: NEEDS_PROOF]"

        if not summary.startswith(prefix):
            reason_note = review.reasoning or "; ".join(review.failed_checks)
            report.summary = f"{prefix} {summary} | Critic: {reason_note}".strip()

        return report

    def evaluate(
        self,
        report: Any,
        signals: Optional[Dict[str, Any]] = None,
        run_llm: bool = True,
        program_intel: Optional[Dict[str, Any]] = None,
        negative_lessons: Optional[List[Dict[str, Any]]] = None,
    ) -> Any:
        """
        Execute deterministic audit followed by Second-Agent Adversarial LLM Critic
        on elevated or vulnerability-bearing reports.
        """
        orig_verdict = str(getattr(report, "verdict", "INFORMATIONAL") or "INFORMATIONAL").upper()
        vulns = getattr(report, "vulnerabilities", []) or []

        if orig_verdict not in ("CRITICAL", "HIGH", "MEDIUM") and not vulns:
            report.critic_review = CriticReview(
                verdict=CriticVerdict.CONFIRMED,
                original_verdict=orig_verdict,
                final_verdict=orig_verdict,
                confidence=float(getattr(report, "confidence", 0.0) or 0.0),
                reasoning="Low/informational observation with no vulnerability claims.",
                critic_model="skipped",
            ).to_dict()
            return report

        observed_evidence = getattr(report, "observed_evidence", None)

        # Stage 1: Deterministic zero-cost audit
        det_failure = self.deterministic_audit(report, observed_evidence=observed_evidence)
        if det_failure is not None:
            return self._apply_review(report, det_failure)

        # Stage 2: Fresh Second-Agent Adversarial LLM Critic
        if self.enabled and run_llm:
            llm_review = self.llm_critic_review(
                report,
                signals=signals,
                observed_evidence=observed_evidence,
                program_intel=program_intel,
                negative_lessons=negative_lessons,
            )
            if llm_review is not None:
                return self._apply_review(report, llm_review)

        report.critic_review = CriticReview(
            verdict=CriticVerdict.CONFIRMED,
            original_verdict=orig_verdict,
            final_verdict=orig_verdict,
            confidence=float(getattr(report, "confidence", 0.0) or 0.0),
            reasoning="Passed deterministic CriticGate verification.",
            critic_model="deterministic",
            gotchas_checked=list(self.select_gotchas_for_report(report).keys()),
        ).to_dict()
        return report
