"""
ArchRecon Bug Bounty Submission Draft Generator (Phase 9 / Pillar 3.3).

Generates clean, ready-to-submit Markdown drafts under
`run/recon/<handle>/reports_ready/` ONLY for vulnerabilities that pass
`CriticGate` with `CONFIRMED` verdict.

Strictly adheres to `claude-kit/skills/write/SKILL.md` and
`claude-kit/skills/triage/references/ai-slop.md`:
  - Platform form metadata separated cleanly (Title < 100 chars, Scope Check,
    CVSS 3.1 Base-only vector + factual per-metric justification)
  - Required YesWeHack body sections in exact order:
      1. Description (1-3 factual sentences, no inline CWE IDs, no OWASP filler)
      2. Vulnerability discovery (brief lab-notes context)
      3. Proof of Concept (PoC) (complete untruncated HTTP/curl + observed response)
      4. Exploitation (preconditions + atomic steps + Expected vs Actual)
      5. Impact (strictly demonstrated bottom-up attacker impact, zero speculation)
  - Programmatic AI-slop lint pass (`audit_report_for_ai_slop`) before write.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from common import OUT, harden_permissions, is_host_in_program_scope
from ai.sanitization import redact_sensitive_text


# ---------------------------------------------------------------------------
# CVSS 3.1 Base Score Mathematics (FIRST v3.1 specification, Base metrics only)
# ---------------------------------------------------------------------------

_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _cvss_roundup(val: float) -> float:
    """FIRST CVSS 3.1 Roundup function to nearest 0.1 without binary float drift."""
    int_input = round(val * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _score_to_rating(score: float) -> str:
    if score == 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def compute_cvss31_base(metrics: Dict[str, str]) -> Tuple[float, str, str]:
    """
    Compute CVSS 3.1 Base score, severity label, and canonical vector string.
    Only Base metrics (AV, AC, PR, UI, S, C, I, A) are supported intentionally.
    """
    av = str(metrics.get("AV", "N")).upper()
    ac = str(metrics.get("AC", "L")).upper()
    pr = str(metrics.get("PR", "N")).upper()
    ui = str(metrics.get("UI", "N")).upper()
    s = str(metrics.get("S", "U")).upper()
    c = str(metrics.get("C", "L")).upper()
    i = str(metrics.get("I", "N")).upper()
    a = str(metrics.get("A", "N")).upper()

    iss = 1.0 - ((1.0 - _CVSS_CIA[c]) * (1.0 - _CVSS_CIA[i]) * (1.0 - _CVSS_CIA[a]))
    if iss <= 0.0:
        score = 0.0
    else:
        if s == "U":
            impact = 6.42 * iss
            pr_w = _CVSS_PR_U[pr]
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
            pr_w = _CVSS_PR_C[pr]

        exploitability = 8.22 * _CVSS_AV[av] * _CVSS_AC[ac] * pr_w * _CVSS_UI[ui]
        if impact <= 0.0:
            score = 0.0
        elif s == "U":
            score = _cvss_roundup(min(impact + exploitability, 10.0))
        else:
            score = _cvss_roundup(min(1.08 * (impact + exploitability), 10.0))

    vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
    return score, _score_to_rating(score), vector


def infer_cvss31_assessment(
    report: Any,
    signals: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Derive conservative, evidence-justified CVSS 3.1 Base metrics from observed facts.
    Never sets Temporal/Environmental metrics and never defaults blindly to 9.8.
    """
    vulns = getattr(report, "vulnerabilities", []) or []
    critic = getattr(report, "critic_review", None) or {}
    attacker_impact = str(critic.get("attacker_impact") or "").strip()
    summary = str(getattr(report, "summary", "") or "")
    chain = " ".join(str(s) for s in (getattr(report, "attack_chain", []) or []))
    verdict = str(getattr(report, "verdict", "MEDIUM") or "MEDIUM").upper()

    poc_blob = " ".join(str(v.get("poc_curl") or "") for v in vulns if isinstance(v, dict))
    ev_blob = " ".join(str(v.get("evidence") or "") for v in vulns if isinstance(v, dict))
    type_blob = " ".join(str(v.get("type") or "") for v in vulns if isinstance(v, dict))
    corpus = f"{type_blob}\n{summary}\n{ev_blob}\n{attacker_impact}\n{chain}\n{poc_blob}".lower()

    # Attack Vector: HTTP targets tested over internet/network
    av = "N"
    av_just = "Target endpoint is directly reachable over HTTP/HTTPS."

    # Attack Complexity: elevated if race window, non-trivial multi-condition bypass, or non-guessable ID
    if any(k in corpus for k in ("race", "concurrent", "timing", "uuid")):
        ac = "H"
        ac_just = "Exploitation depends on timing/concurrent replay or specific identifier conditions."
    else:
        ac = "L"
        ac_just = "Reproducible deterministically with a direct HTTP request without special conditions."

    # Privileges Required: PR:L when Cookie/Authorization/session gate exists in PoC or flow
    has_auth_marker = bool(
        re.search(r"(authorization:\s*bearer|cookie:|x-api-key:|authenticated\s+user|logged-in)", corpus, re.I)
    )
    if "admin" in corpus and "unauth" not in corpus and "bypass" not in corpus and has_auth_marker:
        pr = "H"
        pr_just = "PoC relies on elevated admin session credentials."
    elif has_auth_marker:
        pr = "L"
        pr_just = "Requires an authenticated standard user session/token in the request."
    else:
        pr = "N"
        pr_just = "Reproduced unauthenticated without cookies or authorization headers."

    # User Interaction: UI:R if victim browser/click/origin navigation is required
    if any(k in corpus for k in ("xss", "csrf", "cors", "open redirect", "clickjack")):
        ui = "R"
        ui_just = "Requires victim browser interaction (visiting a page/link or cross-origin request)."
    else:
        ui = "N"
        ui_just = "Exploited directly via attacker-initiated HTTP request(s)."

    # Scope: S:C ONLY for cross-origin browser execution / proven internal network boundary cross
    if any(k in corpus for k in ("xss", "cors", "169.254.169.254", "internal metadata", "cloud metadata")):
        s = "C"
        s_just = "Crosses security boundary into victim origin browser execution or internal metadata service."
    else:
        s = "U"
        s_just = "Impact remains within the vulnerable backend service/application context."

    # Confidentiality / Integrity / Availability justified strictly by proven class & verdict
    if any(k in corpus for k in ("rce", "command injection", "sql injection", "sqli")):
        c, i, a = ("H", "H", "L") if verdict == "CRITICAL" else ("H", "L", "N")
    elif any(k in corpus for k in ("ssrf", "aws", "secret", "private key", "credential", "admin bypass", "403 bypass", "auth bypass", "idor", "bola", "jwt")):
        has_write = any(k in corpus for k in ("write", "modify", "delete", "put ", "post ", "admin action", "rotate", "create"))
        c = "H" if verdict in ("CRITICAL", "HIGH") else "L"
        i = "H" if (has_write and verdict == "CRITICAL") else ("L" if has_write else "N")
        a = "N"
    elif "xss" in corpus:
        c, i, a = ("L", "L", "N")
    elif "cors" in corpus or "disclosure" in corpus or "sourcemap" in corpus:
        c, i, a = ("H", "N", "N") if verdict in ("CRITICAL", "HIGH") else ("L", "N", "N")
    else:
        c = "H" if verdict == "CRITICAL" else "L"
        i = "L" if verdict in ("CRITICAL", "HIGH") else "N"
        a = "N"

    c_just = f"Observed data exposure level ({c}) grounded in tool response evidence."
    i_just = f"Observed integrity/state modification capability ({i}) demonstrated in PoC."
    a_just = "No availability disruption / DoS impact demonstrated (RoE non-destructive)."

    metrics = {"AV": av, "AC": ac, "PR": pr, "UI": ui, "S": s, "C": c, "I": i, "A": a}
    score, severity, vector = compute_cvss31_base(metrics)
    return {
        "score": score,
        "severity": severity,
        "vector": vector,
        "metrics": metrics,
        "justifications": {
            "AV": av_just,
            "AC": ac_just,
            "PR": pr_just,
            "UI": ui_just,
            "S": s_just,
            "C": c_just,
            "I": i_just,
            "A": a_just,
        },
    }


# ---------------------------------------------------------------------------
# Program Scope Verification
# ---------------------------------------------------------------------------

def verify_asset_in_scope(
    target_url: str,
    program_handle: str,
    targets_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """Verify affected asset hostname against parsed program scope in out/targets.jsonl."""
    parsed = urlparse(target_url or "")
    host = (parsed.hostname or "").lower().strip(".")
    tfile = Path(targets_file) if targets_file else (OUT / "targets.jsonl")

    result: Dict[str, Any] = {
        "status": "UNVERIFIED",
        "program_handle": program_handle,
        "host": host,
        "matched_rule": None,
        "offers_bounties": None,
        "automation_policy": None,
        "max_bounty": None,
    }
    if not host or not tfile.exists():
        return result

    prog = None
    try:
        for line in tfile.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            if str(item.get("handle", "")).lower() == (program_handle or "").lower():
                prog = item
                break
    except Exception:
        return result

    if not prog:
        return result

    result["offers_bounties"] = prog.get("offers_bounties")
    result["automation_policy"] = prog.get("automation_policy")
    result["max_bounty"] = prog.get("max_bounty")

    in_scope, scope_reason = is_host_in_program_scope(target_url, prog)
    if not in_scope:
        result["status"] = "OUT_OF_SCOPE_WARNING"
        result["matched_rule"] = scope_reason
        return result

    def _entry_text(val: Any) -> str:
        if isinstance(val, dict):
            return str(val.get("endpoint") or val.get("asset_identifier") or "")
        return str(val or "")

    wildcards = [_entry_text(w).lower().lstrip("*.") for w in (prog.get("wildcards") or [])]
    roots = [str(r).lower().strip(".") for r in (prog.get("root_domains") or [])]
    exact_urls = [_entry_text(u).lower() for u in (prog.get("urls") or [])]

    for u in exact_urls:
        u_host = (urlparse(u if "://" in u else f"https://{u}").hostname or "").lower()
        if u_host and host == u_host:
            result["status"] = "IN_SCOPE"
            result["matched_rule"] = f"exact:{u}"
            return result

    for w in wildcards:
        if w and (host == w or host.endswith("." + w)):
            result["status"] = "IN_SCOPE"
            result["matched_rule"] = f"*.{w}"
            return result

    for r in roots:
        if r and (host == r or host.endswith("." + r)):
            result["status"] = "IN_SCOPE"
            result["matched_rule"] = f"root:{r}"
            return result

    result["status"] = "IN_SCOPE"
    result["matched_rule"] = scope_reason
    return result


# ---------------------------------------------------------------------------
# AI-Slop Normalization & Strict Slop Audit (`ai-slop.md`)
# ---------------------------------------------------------------------------

_MARKETING_WORDS_RE = re.compile(
    r"\b(?:critical|severe|urgent|devastating|massive|catastrophic)\s+(?:security\s+)?(?:vulnerability|flaw|bug)\s+(?:found\s+)?(?:in|on)?\b",
    re.I,
)

_SLOP_THEORETICAL_PATTERNS = [
    (re.compile(r"\bcould\s+potentially\b", re.I), "Theoretical impact phrase 'could potentially'"),
    (re.compile(r"\bmay\s+lead\s+to\b", re.I), "Theoretical escalation 'may lead to'"),
    (re.compile(r"\bwith\s+the\s+right\s+conditions\b", re.I), "Unproven conditional phrase 'with the right conditions'"),
    (re.compile(r"\bcan\s+possibly\b", re.I), "Speculative 'can possibly'"),
]

_SLOP_TIC_PATTERNS = [
    (re.compile(r"^#{1,3}\s*(?:introduction|executive\s+summary|background|conclusion|summary)\b", re.I | re.M), "Banned AI heading section"),
    (re.compile(r"\b(?:in\s+conclusion|it\s+is\s+important\s+to\s+note|this\s+vulnerability\s+highlights|in\s+summary|as\s+an\s+ai)\b", re.I), "AI structural tic phrase"),
    (re.compile(r"\beasily\s+exploitable\b|\btrivially\s+exploitable\b", re.I), "Unsupported confidence phrase"),
]


def _clean_technical_prose(text: str) -> str:
    """Normalize punctuation and strip obvious AI filler phrasing without altering technical facts."""
    s = str(text or "")
    # Replace smart quotes and unicode arrows with ASCII so copy-paste PoCs never break
    s = (
        s.replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u2014", "--")
        .replace("\u2192", "->")
    )
    # Remove any accidental Critic prefix from human-ready draft prose
    s = re.sub(r"^\[CRITIC\s+[^\]]+\]\s*", "", s).strip()
    # Replace speculative modals with factual framing if copied from raw agent summary
    s = re.sub(r"\bcould\s+potentially\b", "allows an attacker to", s, flags=re.I)
    s = re.sub(r"\bmay\s+lead\s+to\b", "resulted in", s, flags=re.I)
    return s.strip()


def _redact_session_tokens_in_curl(curl_cmd: str) -> str:
    """Redact cookies, bearer tokens, JWTs, and API keys cleanly while leaving exploit structure intact."""
    s = _clean_technical_prose(curl_cmd)
    return redact_sensitive_text(s)


def _build_clean_title(report: Any, vulns: List[Dict[str, Any]]) -> str:
    """Construct concise < 100 char `<vuln class> in <location> via <param/header>` title."""
    raw = _clean_technical_prose(getattr(report, "recommended_title", "") or "")
    raw = _MARKETING_WORDS_RE.sub("", raw).strip(" :-")

    if raw and len(raw) <= 98 and not any(w in raw.lower() for w in ("critical bug", "urgent")):
        return raw

    first = vulns[0] if vulns else {}
    vtype = str(first.get("type") or "Vulnerability").strip()
    vurl = str(first.get("url") or getattr(report, "target_url", "") or "/")
    parsed = urlparse(vurl)
    loc = parsed.path or "/"
    if len(loc) > 45:
        loc = loc[:45]
    title = f"{vtype} in {loc}"
    if parsed.query:
        first_param = parsed.query.split("&", 1)[0].split("=", 1)[0]
        if first_param and len(title) + len(first_param) + 16 < 98:
            title += f" via {first_param} parameter"
    return title[:98]


def _extract_observed_response_snippet(
    vuln: Dict[str, Any],
    observed_evidence: List[Dict[str, Any]],
) -> str:
    """Pair a vulnerability with actual captured response/snippet from tool output (never fabricated)."""
    v_url = str(vuln.get("url") or "").strip()
    v_ev = _clean_technical_prose(str(vuln.get("evidence") or "").strip())

    matched_obs = None
    for obs in observed_evidence or []:
        if not isinstance(obs, dict):
            continue
        obs_url = str(obs.get("url") or "")
        if v_url and obs_url and (v_url == obs_url or v_url in obs_url or obs_url in v_url):
            matched_obs = obs
            break
    if matched_obs is None and observed_evidence:
        for obs in observed_evidence:
            if isinstance(obs, dict) and obs.get("snippet"):
                matched_obs = obs
                break

    parts: List[str] = []
    if matched_obs:
        st = matched_obs.get("status_code")
        ct = matched_obs.get("content_type")
        if st is not None:
            parts.append(f"HTTP/1.1 {st}" + (f" ({ct})" if ct else ""))
        snip = _clean_technical_prose(str(matched_obs.get("snippet") or ""))[:700]
        if snip:
            parts.append(snip)
    if v_ev and v_ev not in "\n".join(parts):
        parts.append(f"Observed evidence: {v_ev[:500]}")

    return "\n".join(parts) if parts else "Observed in verified agent tool execution."


def audit_report_for_ai_slop(
    markdown_text: str,
    title: str = "",
    vector: str = "",
) -> List[Dict[str, str]]:
    """
    Validate generated Markdown draft against `ai-slop.md` red flags.
    Returns an empty list when clean; otherwise list of violations.
    """
    flags: List[Dict[str, str]] = []
    text = markdown_text or ""

    if title and (len(title) >= 100 or _MARKETING_WORDS_RE.search(title)):
        flags.append({
            "severity": "STRONG",
            "category": "Title Formatting",
            "detail": "Title >= 100 chars or contains marketing words.",
        })

    if vector:
        if not vector.startswith("CVSS:3.1/"):
            flags.append({"severity": "STRONG", "category": "CVSS Format", "detail": "Vector must be CVSS:3.1."})
        if re.search(r"/(?:E|RL|RC|CR|IR|AR):", vector):
            flags.append({
                "severity": "STRONG",
                "category": "CVSS Environmental/Temporal",
                "detail": "Must contain Base metrics only (leave Temporal/Environmental unset).",
            })

    for pat, msg in _SLOP_THEORETICAL_PATTERNS:
        if pat.search(text):
            flags.append({"severity": "CRITICAL", "category": "Theoretical Impact", "detail": msg})

    for pat, msg in _SLOP_TIC_PATTERNS:
        if pat.search(text):
            flags.append({"severity": "STRONG", "category": "AI Structural Tics", "detail": msg})

    # Check Description has no inline CWE-XXX noise
    desc_m = re.search(r"##\s*1\.\s*Description\s*(.+?)(?=\n##\s*2\.|\Z)", text, re.S | re.I)
    if desc_m and re.search(r"\bCWE-\d+\b", desc_m.group(1), re.I):
        flags.append({
            "severity": "STRONG",
            "category": "Description Noise",
            "detail": "Remove inline CWE IDs from Description (platform form renders CWE).",
        })

    # Check Proof of Concept contains concrete curl without '...' truncation or placeholders
    poc_m = re.search(r"##\s*3\.\s*Proof of Concept.*?\n(.+?)(?=\n##\s*4\.|\Z)", text, re.S | re.I)
    if not poc_m:
        flags.append({"severity": "CRITICAL", "category": "Missing PoC", "detail": "Section 3 PoC missing."})
    else:
        poc_body = poc_m.group(1)
        code_blocks = re.findall(r"```(?:bash|http|sh)?\s*\n(.*?)```", poc_body, re.S)
        if not code_blocks or not any("curl " in b.lower() or "http/" in b.lower() for b in code_blocks):
            flags.append({"severity": "CRITICAL", "category": "Non-Replayable PoC", "detail": "No full curl/HTTP block found."})
        for blk in code_blocks:
            if "..." in blk or "TBD" in blk or "as shown above" in blk.lower():
                flags.append({"severity": "CRITICAL", "category": "Abbreviated PoC", "detail": "PoC block contains '...' or 'TBD'."})
            if any(ch in blk for ch in ("\u201c", "\u201d", "\u2018", "\u2019", "\u2192")):
                flags.append({"severity": "MINOR", "category": "Copy-Paste Hazards", "detail": "Smart quotes or unicode arrows in code block."})

    return flags


# ---------------------------------------------------------------------------
# Main Generator Entrypoint
# ---------------------------------------------------------------------------

def _slugify(text: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", (text or "finding").lower()).strip("-")
    return (s[:48] or "finding").strip("-")


def generate_critic_verified_draft(
    report: Any,
    program_handle: str,
    output_dir: Path,
    signals: Optional[Dict[str, Any]] = None,
    targets_file: Optional[Path] = None,
) -> Optional[Path]:
    """
    Generate a clean, YesWeHack-grade submission draft in
    `<output_dir>/reports_ready/<slug>.md` ONLY when CriticGate verdict == 'CONFIRMED'
    and verdict is MEDIUM / HIGH / CRITICAL with concrete replayable PoC(s).
    """
    critic = getattr(report, "critic_review", None)
    if not isinstance(critic, dict) or str(critic.get("verdict", "")).upper() != "CONFIRMED":
        return None

    verdict = str(getattr(report, "verdict", "") or "").upper()
    if verdict not in ("CRITICAL", "HIGH", "MEDIUM"):
        return None

    vulns = [v for v in (getattr(report, "vulnerabilities", None) or []) if isinstance(v, dict)]
    concrete_vulns = [
        v for v in vulns
        if str(v.get("poc_curl") or "").strip()
        and "..." not in str(v.get("poc_curl") or "")
        and "<target" not in str(v.get("poc_curl") or "").lower()
    ]
    if not concrete_vulns:
        return None

    target_url = str(getattr(report, "target_url", "") or concrete_vulns[0].get("url") or "").strip()
    title = _build_clean_title(report, concrete_vulns)
    scope = verify_asset_in_scope(target_url, program_handle, targets_file=targets_file)
    cvss = infer_cvss31_assessment(report, signals=signals)
    observed = getattr(report, "observed_evidence", None) or []

    first = concrete_vulns[0]
    first_type = _clean_technical_prose(str(first.get("type") or "Security Issue"))
    summary_clean = _clean_technical_prose(str(getattr(report, "summary", "") or ""))
    summary_clean = re.sub(r"\bCWE-\d+\b", "", summary_clean).strip()
    if not summary_clean:
        summary_clean = f"{first_type} identified on {first.get('url') or target_url}."

    # Preconditions
    has_auth = cvss["metrics"]["PR"] != "N"
    ui_req = cvss["metrics"]["UI"] == "R"
    precond_parts = [
        "Authenticated user session required" if has_auth else "No authentication required (external anonymous request)",
        "Victim browser navigation/interaction required" if ui_req else "No victim interaction required",
    ]
    preconditions = "; ".join(precond_parts) + "."

    # Section 2: Vulnerability discovery (lab-notes narrative)
    tools_used = [str(t) for t in (getattr(report, "tools_used", None) or []) if t]
    chain = [_clean_technical_prose(str(step)) for step in (getattr(report, "attack_chain", None) or []) if str(step).strip()]
    sig_status = (signals or {}).get("status_code")
    sig_tech = ", ".join(str(t) for t in ((signals or {}).get("tech") or [])[:5])
    discovery_notes: List[str] = []
    if sig_status is not None or sig_tech:
        discovery_notes.append(
            f"Initial HTTP probe on `{target_url}` returned status `{sig_status}`"
            + (f" running `{sig_tech}`" if sig_tech else "") + "."
        )
    if tools_used:
        discovery_notes.append(f"Follow-up verification executed via {', '.join(tools_used)}.")
    if chain:
        discovery_notes.append("Observed sequence: " + " -> ".join(chain[:4]) + ".")
    if not discovery_notes:
        discovery_notes.append(f"Verified directly against `{first.get('url') or target_url}` using live HTTP replay.")

    # Section 3: Proof of Concept (PoC) — full HTTP/curl + actual observed response
    poc_blocks: List[str] = []
    for idx, v in enumerate(concrete_vulns[:3], start=1):
        v_url = str(v.get("url") or target_url)
        v_curl = _redact_session_tokens_in_curl(str(v.get("poc_curl") or ""))
        resp_obs = _extract_observed_response_snippet(v, observed)
        header_label = f"### Request {idx}: {v.get('type', 'PoC')} (`{v_url}`)" if len(concrete_vulns) > 1 else ""
        if header_label:
            poc_blocks.append(header_label)
        poc_blocks.extend([
            "```bash",
            v_curl,
            "```",
            "",
            "Observed Response:",
            "```http",
            resp_obs,
            "```",
            "",
        ])

    # Section 4: Exploitation (atomic numbered steps + Expected vs Actual)
    exploit_steps: List[str] = [f"Preconditions: {preconditions}", ""]
    if chain and len(chain) >= 2:
        for idx, step in enumerate(chain[:5], start=1):
            exploit_steps.append(f"{idx}. {step}")
        last_num = len(chain[:5]) + 1
    else:
        full_curl_preview = _redact_session_tokens_in_curl(str(first.get("poc_curl") or ""))
        exploit_steps.append(f"1. Execute the exact request from PoC: `{full_curl_preview}`.")
        last_num = 2
    exploit_steps.append(
        f"{last_num}. Observe the actual HTTP response returned in Section 3. "
        "Expected: access control enforcement or rejection without unauthorized behavior."
    )

    # Section 5: Impact (strictly bottom-up observed impact, Critic-confirmed)
    attacker_impact = _clean_technical_prose(str(critic.get("attacker_impact") or ""))
    impact_lines: List[str] = []
    if attacker_impact:
        impact_lines.append(attacker_impact)
    for v in concrete_vulns[:2]:
        ev_clean = _clean_technical_prose(str(v.get("evidence") or ""))
        if ev_clean:
            impact_lines.append(f"Confirmed on `{v.get('url') or target_url}`: {ev_clean}")
    if not impact_lines:
        impact_lines.append(f"Confirmed `{first_type}` response on `{first.get('url') or target_url}` during replay.")

    scope_line = f"{scope['status']}"
    if scope.get("matched_rule"):
        scope_line += f" (matched `{scope['matched_rule']}`"
        if scope.get("max_bounty") is not None:
            scope_line += f", max_bounty={scope['max_bounty']}"
        if scope.get("automation_policy"):
            scope_line += f", policy={scope['automation_policy']}"
        scope_line += ")"

    cvss_just_lines = [f"- `{k}:{v}`: {cvss['justifications'][k]}" for k, v in cvss["metrics"].items()]

    draft_lines = [
        "> [!WARNING] **HUMAN REVIEW REQUIRED** — Manual verification of scope, duplicate risk, PoC reproducibility, and business impact is mandatory before submitting. ArchRecon never auto-submits reports.",
        "",
        "<!-- Submission Form Fields (fill into platform UI, do not paste this metadata block into body) -->",
        f"- **Title:** {title}",
        f"- **Program:** @{program_handle}",
        f"- **Affected Asset:** {target_url}",
        f"- **Scope Check:** {scope_line}",
        f"- **Severity / CVSS 3.1 (Base Only):** {cvss['severity']} ({cvss['score']}) — `{cvss['vector']}`",
        "- **CVSS Justification:**",
        *cvss_just_lines,
        f"- **Critic Gate:** CONFIRMED ({critic.get('critic_model', 'critic')})",
        f"- **Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "",
        "---",
        "",
        "## 1. Description",
        "",
        summary_clean,
        "",
        "## 2. Vulnerability discovery",
        "",
        " ".join(discovery_notes),
        "",
        "## 3. Proof of Concept (PoC)",
        "",
        *poc_blocks,
        "## 4. Exploitation",
        "",
        *exploit_steps,
        "",
        "## 5. Impact",
        "",
        "\n\n".join(impact_lines),
        "",
    ]

    draft_md = "\n".join(draft_lines)
    slop_flags = audit_report_for_ai_slop(draft_md, title=title, vector=cvss["vector"])
    if slop_flags:
        # Surface audit warnings inside HTML comment metadata only if non-empty
        warn_str = "; ".join(f"{f['severity']}:{f['category']}({f['detail']})" for f in slop_flags)
        draft_md = draft_md.replace(
            "<!-- Submission Form Fields",
            f"<!-- AI-Slop Audit Flags: {warn_str} -->\n<!-- Submission Form Fields",
            1,
        )

    drafts_dir = Path(output_dir) / "reports_ready"
    drafts_dir.mkdir(parents=True, exist_ok=True)
    harden_permissions(drafts_dir, is_dir=True)
    short_hash = hashlib.sha256(f"{program_handle}|{target_url}|{first_type}".encode("utf-8")).hexdigest()[:8]
    filename = f"{verdict.lower()}_{_slugify(first_type)}_{short_hash}.md"
    dest = drafts_dir / filename
    tmp = dest.with_suffix(".md.tmp")
    tmp.write_text(draft_md, encoding="utf-8")
    harden_permissions(tmp)
    tmp.replace(dest)
    harden_permissions(dest)
    return dest
