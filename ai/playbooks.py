"""
ArchRecon Conditional Micro-Playbooks & App-Purpose Grounding (Phase 7 / Pillar 2.2).

Distilled from AI-HUNTING.md and 02_impact_vs_misconfig_and_bypasses.md:
  - Injects ONLY technology-relevant checklists (JWT, SSRF, CORS, GraphQL) when matching signals exist.
  - Triggers Chain Escalation guidance when 2+ smaller findings/primitives accumulate.
  - Enforces Mandatory Step 1 (App Purpose & Trust Boundary) + Known Negative Findings suppression.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


_URL_PARAM_RE = re.compile(
    r"(?:^|[?&/])(url|uri|webhook|notify_url|callback|redirect|redirect_uri|next|target|dest|avatar|fetch|proxy|feed)(?:=|/|$)",
    re.I,
)


def _signal_corpus(
    target_url: str,
    signals: Optional[Dict[str, Any]],
    existing_findings: Optional[List[str]],
) -> str:
    parts: List[str] = [target_url or ""]
    if signals:
        for k in ("title", "server", "webserver", "content_type", "url"):
            val = signals.get(k)
            if val:
                parts.append(str(val))
        tech = signals.get("tech") or []
        if isinstance(tech, list):
            parts.extend(str(t) for t in tech)
        for hdr_key in ("header", "headers"):
            hdrs = signals.get(hdr_key)
            if isinstance(hdrs, dict):
                parts.extend(f"{hk}: {hv}" for hk, hv in hdrs.items())
    if existing_findings:
        parts.extend(str(f) for f in existing_findings)
    return "\n".join(parts)


def detect_playbook_keys(
    target_url: str,
    signals: Optional[Dict[str, Any]] = None,
    existing_findings: Optional[List[str]] = None,
) -> List[str]:
    """Return ordered list of micro-playbook keys triggered for the current target."""
    corpus = _signal_corpus(target_url, signals, existing_findings)
    low = corpus.lower()
    keys: List[str] = []

    if any(t in low for t in ("jwt", "eyj", "bearer", "jwk", "oidc", "oauth")):
        keys.append("jwt")

    if _URL_PARAM_RE.search(corpus) or any(
        t in low for t in ("webhook", "ssrf", "url preview", "fetch_url", "redirect_uri", "pdf generator")
    ):
        keys.append("ssrf")

    if any(t in low for t in ("cors", "access-control-allow-origin", "acao", "/api/", "/graphql")):
        keys.append("cors")

    if "graphql" in low or "/gql" in low:
        keys.append("graphql")

    # Chain Escalation when 2+ distinct signals/small findings exist or combinable primitives show up
    findings_list = [f for f in (existing_findings or []) if str(f).strip()]
    has_chain_primitives = any(
        p in low for p in ("self-xss", "csrf", "open redirect", "403", "idor", "oauth", "source map", "sourcemap")
    )
    if len(findings_list) >= 2 or has_chain_primitives:
        keys.append("chain_escalation")

    return keys


_PLAYBOOK_TEXT: Dict[str, str] = {
    "jwt": (
        "[JWT MICRO-PLAYBOOK]\n"
        "- Check alg:none downgrade (eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0...) and RS256->HS256 key confusion.\n"
        "- Test `kid` header path traversal (`../../dev/null` signed with empty key) or SQLi & `jku`/`jwk` header spoofing.\n"
        "- Probe claim tampering (`role: admin`, `sub`, `tenant_id`, `org_id`) and cross-subdomain token reuse."
    ),
    "ssrf": (
        "[SSRF MICRO-PLAYBOOK]\n"
        "- Test internal loopback & cloud metadata: `http://127.0.0.1/`, `http://[::1]/`, `http://169.254.169.254/latest/meta-data/`.\n"
        "- Bypass naive allowlists using `@` parser differentials, octal/decimal IPs (`http://2130706433/`), or 302 redirects.\n"
        "- Requirement: Prove internal HTTP body or metadata exfiltration — DNS-only pingback is NOT HIGH/CRITICAL."
    ),
    "cors": (
        "[CORS MICRO-PLAYBOOK]\n"
        "- Run `check_cors_policy` which verifies BOTH OPTIONS and GET with `http://localhost.<rand>.attacker.invalid` & evil origins.\n"
        "- Only confirm CORS if `Access-Control-Allow-Credentials: true` + non-wildcard origin reflection occurs on an authenticated data endpoint."
    ),
    "graphql": (
        "[GRAPHQL MICRO-PLAYBOOK]\n"
        "- Test introspection query, alias/batch rate-limit bypass, Relay node IDOR enumeration, and field-level auth gaps between queries & mutations."
    ),
    "chain_escalation": (
        "[CHAIN ESCALATION HINT (2+ Primitives Detected)]\n"
        "- Combine weak primitives instead of reporting standalone low/N/A bugs:\n"
        "  * Self-XSS + CSRF on profile/settings -> Stored XSS Account Takeover.\n"
        "  * Open Redirect + OAuth/SSO (`redirect_uri` / `next`) -> Authorization Code / Token Theft.\n"
        "  * Info Leak (source map / internal URL / debug header) + 403 Bypass / IDOR -> Authenticated Pivot."
    ),
}


def build_targeted_playbooks(
    target_url: str,
    signals: Optional[Dict[str, Any]] = None,
    existing_findings: Optional[List[str]] = None,
) -> List[str]:
    """Return formatted conditional micro-playbook strings for triggered classes."""
    return [_PLAYBOOK_TEXT[k] for k in detect_playbook_keys(target_url, signals, existing_findings)]


def build_agent_briefing_sections(
    target_url: str,
    signals: Optional[Dict[str, Any]] = None,
    existing_findings: Optional[List[str]] = None,
    negative_findings: Optional[List[Dict[str, Any]]] = None,
    program_intel: Optional[Dict[str, Any]] = None,
    positive_exemplars: Optional[List[Dict[str, Any]]] = None,
    negative_lessons: Optional[List[Dict[str, Any]]] = None,
) -> str:
    """
    Build structured Phase-2 grounding sections injected into AgentBrain's initial context:
      1. App Purpose & Trust Boundary checkpoint
      2. Known Negative Findings (False Positives / Clean checks to skip)
      3. Field-Verification Experience Replay (Rewarded Exemplars & Penalized Anti-Patterns)
      4. Program Hacktivity & Triager Intelligence (if cached in MemoryStore)
      5. Conditional Technology Micro-Playbooks
    """
    sections: List[str] = [
        "MANDATORY STEP 1 — APP PURPOSE & TRUST BOUNDARY:\n"
        "  Before reporting ANY Information Disclosure, IDOR, or Exposure, first determine:\n"
        "  (a) What is this application's intended public purpose (e.g. storefront, docs, public creator profiles, marketing assets)?\n"
        "  (b) What data is INTENTIONALLY public vs protected behind auth/tenant boundaries?\n"
        "  Do NOT report public storefront data, public static asset listings, or intended public endpoints as vulnerabilities."
    ]

    if negative_findings:
        neg_lines = ["KNOWN NEGATIVE FINDINGS (PREVIOUSLY VERIFIED CLEAN / FALSE POSITIVE — DO NOT RE-TEST):"]
        for item in negative_findings[:8]:
            u = item.get("url") or ""
            vc = item.get("vuln_class") or "general"
            rs = item.get("reason") or "verified clean/FP"
            neg_lines.append(f"  - [{vc}] {u}: {rs[:140]}")
        sections.append("\n".join(neg_lines))

    if positive_exemplars or negative_lessons:
        try:
            from ai.feedback_loop import format_feedback_hints
            fb_block = format_feedback_hints(positive_exemplars, negative_lessons, max_chars=950)
            if fb_block:
                sections.append(fb_block)
        except Exception:
            pass

    if program_intel and isinstance(program_intel, dict):
        acc = program_intel.get("accepted_vuln_classes") or []
        rej = program_intel.get("rejected_patterns") or []
        hot = program_intel.get("hot_prefixes") or []
        avg_b = float(program_intel.get("avg_bounty") or 0.0)
        disc_n = int(program_intel.get("disclosed_count") or 0)
        if acc or rej or hot:
            intel_lines = [
                f"PROGRAM HACKTIVITY INTEL (disclosed={disc_n}, avg_bounty=${avg_b:.0f}):"
            ]
            if acc:
                top_acc = ", ".join(
                    f"{a.get('vuln_class')}({a.get('count')})" for a in acc[:5] if isinstance(a, dict)
                )
                if top_acc:
                    intel_lines.append(f"  - Historically Rewarded Classes: {top_acc}")
            if hot:
                intel_lines.append(f"  - High-Yield Paths/Subdomains: {', '.join(str(p) for p in hot[:6])}")
            if rej:
                intel_lines.append(f"  - Triager Rejected / Low-Signal Themes (avoid): {', '.join(str(r) for r in rej[:5])}")
            sections.append("\n".join(intel_lines))

    playbooks = build_targeted_playbooks(target_url, signals, existing_findings)
    if playbooks:
        sections.append("CONDITIONAL TECH MICRO-PLAYBOOKS:\n" + "\n\n".join(playbooks))

    dfd_hyps = (signals or {}).get("dfd_hypotheses") if isinstance(signals, dict) else None
    skill_refs = select_archhunter_skill_refs(target_url, signals, dfd_hyps)
    skill_blocks = []
    for ref in skill_refs[:2]:
        excerpt = load_archhunter_skill_excerpt(ref, max_chars=900)
        if excerpt:
            skill_blocks.append(f"[{ref}]\n{excerpt}")
    if skill_blocks:
        sections.append("ARCHHUNTER MECHANISM STRATEGY:\n" + "\n\n".join(skill_blocks))

    return "\n\n".join(sections)


_ARCHHUNTER_REPO_ROOT = Path(__file__).resolve().parents[1]
_PRIORITY_SKILL_HEADINGS = (
    "offensive pivot",
    "audit goal",
    "step-by-step",
    "validation strategy",
    "escalation",
    "operational checklist",
    "recognition patterns",
)


def resolve_archhunter_skills_dir() -> Optional[Path]:
    """Locate the ArchHunter `skills/` directory via env, local bundle, or sibling repo."""
    env_dir = (os.environ.get("ARCHHUNTER_SKILLS_DIR") or "").strip()
    candidates: List[Path] = []
    if env_dir:
        candidates.append(Path(env_dir))
    env_root = (os.environ.get("ARCHHUNTER_DIR") or "").strip()
    if env_root:
        candidates.append(Path(env_root) / "skills")
    candidates.extend([
        _ARCHHUNTER_REPO_ROOT / "config" / "archhunter_skills",
        _ARCHHUNTER_REPO_ROOT.parent / "ArchHunter" / "skills",
    ])
    for cand in candidates:
        if cand.is_dir():
            return cand
    return None


def load_archhunter_skill_excerpt(skill_ref: str, max_chars: int = 1000) -> str:
    """
    Safely load an actionable markdown excerpt from an ArchHunter skill path
    (e.g. `skills/auth_logic/oauth_sso_integrity.md`), blocking path traversal.
    """
    if not skill_ref or not isinstance(skill_ref, str):
        return ""
    norm = skill_ref.replace("\\", "/").strip().lstrip("/")
    if norm.startswith("skills/"):
        norm = norm[len("skills/"):]
    if not norm.endswith(".md") or ".." in norm.split("/") or norm.startswith("/"):
        return ""

    skills_dir = resolve_archhunter_skills_dir()
    if skills_dir is None:
        return ""

    try:
        base_resolved = skills_dir.resolve()
        target = (base_resolved / norm).resolve()
        if not target.is_relative_to(base_resolved) or not target.is_file():
            return ""
        text = target.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""

    lines = text.splitlines()
    selected: List[str] = []
    capturing = False
    for line in lines:
        low = line.strip().lower()
        if low.startswith("## "):
            capturing = any(k in low for k in _PRIORITY_SKILL_HEADINGS)
            if capturing:
                selected.append(line)
            continue
        if capturing:
            selected.append(line)

    body = "\n".join(selected).strip()
    if not body:
        body = "\n".join(lines[:35]).strip()
    return body[:max_chars]


_SKILL_ROUTING_RULES: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    # Auth / Identity / SSO / Takeover
    (("saml", "xsw", "xml signature", "sso"), "skills/auth_logic/saml_xsw_sso.md"),
    (("oauth", "oidc", "openid", "redirect_host", "login", "cognito", "okta", "keycloak"), "skills/auth_logic/oauth_sso_integrity.md"),
    (("pre-auth", "signup", "register", "invite", "reset", "forgot"), "skills/auth_logic/pre_account_takeover.md"),
    (("idor", "bola", "tenant", "org_id", "account_id", "user_id"), "skills/auth_logic/logic_idor_auth.md"),
    # Perimeter / Caching / Edge / WAF
    (("cache", "varnish", "fastly", "cloudfront", "akamai", "cdn-cgi", "x-cache"), "skills/state_management/cache_attacks.md"),
    (("nginx", "openresty", "x-accel", "alias"), "skills/infrastructure/nginx_server_edge_misconfigs.md"),
    (("cloudflare", "waf", "akamai", "imperva", "incapsula", "origin"), "skills/infrastructure/origin_ip_discovery_waf_bypass.md"),
    (("429", "rate limit", "ratelimit", "throttle", "otp", "mfa", "brute"), "skills/state_management/rate_limiting_evasion.md"),
    # State / CORS / CSRF / WebSocket
    (("cors", "access-control-allow-origin"), "skills/state_management/cors_regex_bypass.md"),
    (("csrf", "samesite", "set-cookie", "missing_samesite", "missing_httponly"), "skills/state_management/cross_subdomain_csrf.md"),
    (("websocket", "ws://", "wss://", "socket.io", "upgrade"), "skills/state_management/websocket_state_abuse.md"),
    (("webhook", "callback", "ssrf", "zipkin", "actuator", "proxy"), "skills/infrastructure/backend_ssrf_rce.md"),
    # Cloud / AI / Emerging / API Shadow
    (("aws", "s3", "iam", "sts", "imds", "gcp", "azure", "blob.core"), "skills/infrastructure/cloud_key_pivoting.md"),
    (("llm", "rag", "langchain", "openai", "anthropic", "vector", "embedding", "prompt"), "skills/emerging/llm_rag_privesc.md"),
    (("graphql", "/gql"), "skills/infrastructure/graphql_attacks.md"),
    (("staging", "acceptance", "dev.", "-dev", "uat", "sandbox"), "skills/auth_logic/shadow_api_exploitation.md"),
)


def select_archhunter_skill_refs(
    target_url: str,
    signals: Optional[Dict[str, Any]] = None,
    dfd_hyps: Optional[List[Dict[str, Any]]] = None,
) -> List[str]:
    """Select top relevant ArchHunter mechanism skill references for the target."""
    refs: List[str] = []
    for h in (dfd_hyps or []):
        ref = str((h or {}).get("skill_reference") or "").strip()
        if ref and ref not in refs:
            refs.append(ref)

    sigs = signals or {}
    parts = [_signal_corpus(target_url, sigs, None)]
    for extra_key in ("cookie_issues", "redirect_host", "auth_surface", "intel_headers"):
        val = sigs.get(extra_key)
        if val:
            parts.append(str(val))
    corpus = " ".join(parts).lower()

    if sigs.get("status_code") in (401, 403) or "403" in corpus:
        refs.append("skills/infrastructure/forbidden_403_bypass.md")
    if sigs.get("status_code") == 429:
        refs.append("skills/state_management/rate_limiting_evasion.md")
    if sigs.get("cookie_issues") or sigs.get("redirect_host") or sigs.get("auth_surface"):
        refs.append("skills/auth_logic/oauth_sso_integrity.md")

    for markers, skill_path in _SKILL_ROUTING_RULES:
        if any(m in corpus for m in markers):
            refs.append(skill_path)

    deduped: List[str] = []
    for r in refs:
        if r and r not in deduped:
            deduped.append(r)
    return deduped[:4]
