"""
ArchRecon AI-to-AI Field-Verification Feedback Loop (Outcome-Driven Calibration).

Designed for an external Technical Field-Verification Model:
  1. Exports unverified AI findings & high-signal cognitive leads (`field_queue.jsonl` / `.md`)
     with deterministic `finding_id` and normalized signal tags.
  2. Accepts evidence-backed field outcomes (`confirmed_bounty`, `confirmed_valid`, `useful_lead`,
     `inconclusive_blocked`, `out_of_scope`, `duplicate_known`, `false_positive`,
     `intended_public_behavior`, `noise_or_redirect_trap`).
  3. Feeds outcomes back into ArchRecon via:
     - Positive Few-Shot Exemplars (`get_positive_exemplars`)
     - Global & Program-Scoped Anti-Patterns (`get_negative_lessons` + `negative_findings`)
     - Bounded Bayesian Signal Calibration (`[-20, +20]` when `samples >= 3`) for `rank_targets.py`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from pydantic import BaseModel, Field, model_validator

from ai.memory_store import MemoryStore, now_iso, resolve_default_memory_db_path
from ai.sanitization import redact_sensitive_text


class FieldOutcome(str, Enum):
    CONFIRMED_BOUNTY = "confirmed_bounty"
    CONFIRMED_VALID = "confirmed_valid"
    USEFUL_LEAD = "useful_lead"
    INCONCLUSIVE_BLOCKED = "inconclusive_blocked"
    OUT_OF_SCOPE = "out_of_scope"
    DUPLICATE_KNOWN = "duplicate_known"
    FALSE_POSITIVE = "false_positive"
    INTENDED_PUBLIC_BEHAVIOR = "intended_public_behavior"
    NOISE_OR_REDIRECT_TRAP = "noise_or_redirect_trap"


OUTCOME_META: Dict[str, Dict[str, Any]] = {
    FieldOutcome.CONFIRMED_BOUNTY.value: {
        "reward": 3,
        "scope_only": False,
        "requires_evidence": True,
        "requires_reason": False,
        "description": "Exploit proven in field and bounty-worthy impact confirmed.",
    },
    FieldOutcome.CONFIRMED_VALID.value: {
        "reward": 2,
        "scope_only": False,
        "requires_evidence": True,
        "requires_reason": False,
        "description": "Reproducible vulnerability confirmed in live testing.",
    },
    FieldOutcome.USEFUL_LEAD.value: {
        "reward": 1,
        "scope_only": False,
        "requires_evidence": True,
        "requires_reason": False,
        "description": "Real exposed surface / actionable lead worth ranking high (needs auth/chaining).",
    },
    FieldOutcome.INCONCLUSIVE_BLOCKED.value: {
        "reward": 0,
        "scope_only": False,
        "requires_evidence": False,
        "requires_reason": False,
        "description": "Blocked by WAF, captcha, timeout, or missing auth creds — neutral (no penalty).",
    },
    FieldOutcome.OUT_OF_SCOPE.value: {
        "reward": -1,
        "scope_only": True,
        "requires_evidence": False,
        "requires_reason": True,
        "description": "Out of program scope — suppressed for this program/URL only.",
    },
    FieldOutcome.DUPLICATE_KNOWN.value: {
        "reward": -1,
        "scope_only": True,
        "requires_evidence": False,
        "requires_reason": True,
        "description": "Known duplicate/N/A on this program — suppressed for this program/URL only.",
    },
    FieldOutcome.FALSE_POSITIVE.value: {
        "reward": -2,
        "scope_only": False,
        "requires_evidence": False,
        "requires_reason": True,
        "description": "Claimed issue failed live verification or evidence was misread.",
    },
    FieldOutcome.INTENDED_PUBLIC_BEHAVIOR.value: {
        "reward": -2,
        "scope_only": False,
        "requires_evidence": False,
        "requires_reason": True,
        "description": "Endpoint works intentionally as public feature/storefront/docs/publishable data.",
    },
    FieldOutcome.NOISE_OR_REDIRECT_TRAP.value: {
        "reward": -2,
        "scope_only": False,
        "requires_evidence": False,
        "requires_reason": True,
        "description": "Redirect trap, Zero-Trust login wall, dead CDN edge, or wildcard catch-all.",
    },
}

_VULN_SYNONYMS = (
    (("ssrf", "server-side request forgery", "metadata"), "ssrf"),
    (("bola", "idor", "broken object level", "insecure direct object"), "idor"),
    (("xss", "cross-site scripting"), "xss"),
    (("sqli", "sql injection"), "sqli"),
    (("ssti", "template injection"), "ssti"),
    (("oauth", "saml", "oidc", "sso", "jwt", "auth bypass", "authentication bypass", "403 bypass"), "auth_bypass"),
    (("cors", "access-control-allow-origin"), "cors"),
    (("graphql", "introspection"), "graphql"),
    (("open redirect",), "open_redirect"),
    (("subdomain takeover", "takeover"), "takeover"),
    (("secret", "api key", "private key", "credential", "token leak"), "secret_exposure"),
    (("source map", "sourcemap", "swagger", "openapi", "zipkin", "actuator", "info disclosure", "debug"), "info_disclosure"),
    (("rce", "command injection", "remote code"), "rce"),
    (("smuggling", "h2_gateway", "desync", "cl.te", "te.cl"), "smuggling"),
    (("race condition",), "race_condition"),
    (("csrf",), "csrf"),
    (("shadow_api", "api_fuzzing"), "api_surface"),
)


def normalize_vuln_class(raw: Optional[str]) -> str:
    txt = str(raw or "").strip().lower()
    if not txt:
        return "general"
    for markers, canonical in _VULN_SYNONYMS:
        if any(m in txt for m in markers):
            return canonical
    # Only keep short explicit class identifiers; avoid turning free-form prose into truncated slugs.
    if len(txt) > 40 or txt.count(" ") >= 3:
        return "general"
    slug = re.sub(r"[^a-z0-9]+", "_", txt).strip("_")[:40]
    return slug or "general"


def compute_finding_id(
    program_handle: str,
    target_url: str,
    vuln_class: str = "",
    kind: str = "agent",
) -> str:
    """Compute a stable, URL/program/class-scoped deterministic ID for pending/recorded feedback."""
    h = str(program_handle or "").strip().lower()
    u = str(target_url or "").strip()
    vc = normalize_vuln_class(vuln_class)
    k = re.sub(r"[^a-z0-9]+", "", str(kind or "agent").lower())[:6] or "ag"
    digest = hashlib.sha256(f"{k}|{h}|{u}|{vc}".encode("utf-8")).hexdigest()[:10]
    return f"{k}_{digest}"


def extract_feedback_signal_tags(
    signals: Optional[Dict[str, Any]] = None,
    reasons: Optional[Sequence[str]] = None,
    vuln_class: str = "",
    target_url: str = "",
) -> List[str]:
    """Extract normalized pattern tags shared between rank_targets.py and ai_feedback calibration."""
    tags = set()
    sig = signals if isinstance(signals, dict) else {}

    status = sig.get("status_code")
    if status:
        try:
            tags.add(f"status:{int(status)}")
        except (TypeError, ValueError):
            pass

    for t in sig.get("tech") or []:
        ts = re.sub(r"[^a-z0-9._-]+", "-", str(t).strip().lower()).strip("-")
        if ts:
            tags.add(f"tech:{ts[:40]}")

    for fp in sig.get("fp_flags") or []:
        fs = re.sub(r"[^a-z0-9._-]+", "_", str(fp).strip().lower()).strip("_")
        if fs:
            tags.add(f"fp:{fs}")
    if sig.get("cert_invalid"):
        tags.add("tls:cert-invalid")

    url = str(target_url or sig.get("url") or "").strip()
    if url:
        parsed = urlparse(url)
        if parsed.port and parsed.port not in (80, 443):
            tags.add(f"port:{parsed.port}")

    for raw_r in list(reasons or []) + list(sig.get("reasons") or []):
        r = str(raw_r or "").strip().lower()
        if not r:
            continue
        if r.startswith(("tech:", "port:", "surface:", "dfd:", "auth:", "cookie:", "fp:", "tls:")):
            base = r.split("(", 1)[0].strip()
            tags.add(base[:50])
        elif r.startswith(("env:", "admin:", "infra:", "api:")):
            prefix, _, val = r.partition(":")
            for part in val.split(",")[:3]:
                p = part.strip()
                if p:
                    tags.add(f"{prefix}:{p[:30]}")
        elif r == "json-api":
            tags.add("json-api")

    vc = normalize_vuln_class(vuln_class)
    if vc and vc != "general":
        tags.add(f"vuln:{vc}")

    return sorted(tags)[:25]


class FieldVerdictSubmission(BaseModel):
    """Strict validated schema for outcomes returned by the Technical Field-Verification Model."""

    finding_id: str = Field(..., min_length=4, max_length=80)
    outcome: FieldOutcome
    program_handle: str = Field(default="")
    target_url: str = Field(default="")
    root_domain: str = Field(default="")
    vuln_class: str = Field(default="general")
    severity: str = Field(default="")
    verdict: str = Field(default="")
    signal_tags: List[str] = Field(default_factory=list)
    poc_curl: str = Field(default="")
    field_evidence: str = Field(default="")
    failure_reason: str = Field(default="")
    reusable_lesson: str = Field(default="")
    source_model: str = Field(default="")
    verifier_model: str = Field(default="external-technical-verifier")
    report_path: str = Field(default="")
    reward_override: Optional[int] = Field(default=None, ge=-3, le=3)

    @model_validator(mode="after")
    def _enforce_evidence_or_reason(self) -> "FieldVerdictSubmission":
        meta = OUTCOME_META[self.outcome.value]
        ev = (self.field_evidence or "").strip()
        rs = (self.failure_reason or "").strip()
        lesson = (self.reusable_lesson or "").strip()

        if meta["requires_evidence"] and len(ev) < 8:
            raise ValueError(
                f"Outcome '{self.outcome.value}' requires concrete `field_evidence` (>= 8 chars) "
                "describing observed HTTP status/body/impact."
            )
        if meta["requires_reason"] and len(rs) < 5 and len(lesson) < 5:
            raise ValueError(
                f"Outcome '{self.outcome.value}' requires `failure_reason` or `reusable_lesson` "
                "(>= 5 chars) explaining why the finding failed or was out-of-scope."
            )
        return self


def _resolve_run_subdir(explicit: Optional[Path], subdir: str, common_attr: str) -> Path:
    """Resolve `run/<subdir>` honoring explicit override or dynamic `ARCHRECON_HOME`."""
    if explicit:
        return Path(explicit)
    env_home = (os.environ.get("ARCHRECON_HOME") or "").strip()
    if env_home:
        return Path(env_home) / "run" / subdir
    import common
    return Path(getattr(common, common_attr))


_WEB_TWIN_PORTS = frozenset({None, 80, 443, 8080, 8443})


def _canonical_web_twin_info(handle: str, url: str) -> Tuple[bool, Tuple[str, str, str, str], Tuple[int, int]]:
    """
    Identify standard HTTP/HTTPS port-twin URLs (`:80/:443/:8080/:8443`) for the same
    `(program_handle, host, normalized_path_query)` while keeping custom ports distinct.
    """
    p = urlparse(str(url or "").strip())
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    try:
        port = p.port
    except ValueError:
        port = None
    norm_path = (p.path or "/").rstrip("/") or "/"
    if p.query:
        norm_path = f"{norm_path}?{p.query}"

    scheme_rank = 0 if scheme == "https" else (1 if scheme == "http" else 2)
    port_rank_map = {None: 0, 443: 0, 8443: 1, 8080: 2, 80: 3}
    port_rank = port_rank_map.get(port, 4)

    if host and port in _WEB_TWIN_PORTS and scheme in ("http", "https"):
        return True, ("web", str(handle or "").lower(), host, norm_path), (scheme_rank, port_rank)
    return False, ("exact", str(handle or "").lower(), f"{host}:{port or ''}", norm_path), (scheme_rank, port_rank)


_SOURCE_GROUP_RANK = {"agent_report": 0, "cognitive_lead": 1, "ranked_target": 2}


def _deduplicate_port_twins(candidates: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    """Collapse HTTP/HTTPS web port-twins into their preferred canonical HTTPS representative."""
    grouped: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = {}
    for item in candidates:
        _, canon_key, _ = _canonical_web_twin_info(item.get("program_handle", ""), item.get("target_url", ""))
        grouped.setdefault(canon_key, []).append(item)

    deduped: List[Dict[str, Any]] = []
    collapsed_count = 0
    for group in grouped.values():
        if len(group) == 1:
            deduped.append(group[0])
            continue
        group.sort(
            key=lambda it: (
                _SOURCE_GROUP_RANK.get(str(it.get("source_kind") or ""), 9),
                _canonical_web_twin_info(it.get("program_handle", ""), it.get("target_url", ""))[2][0],
                _canonical_web_twin_info(it.get("program_handle", ""), it.get("target_url", ""))[2][1],
                int(it.get("tier_rank") or 9),
                -float(it.get("priority_score") or 0.0),
                -float(it.get("confidence") or 0.0),
            )
        )
        winner = dict(group[0])
        winner["priority_score"] = max(float(it.get("priority_score") or 0.0) for it in group)
        winner["tier_rank"] = min(int(it.get("tier_rank") or 9) for it in group)
        twins: List[str] = []
        for other in group[1:]:
            u = str(other.get("target_url") or "")
            if u and u != winner.get("target_url") and u not in twins:
                twins.append(u)
        if twins:
            winner["twin_urls"] = twins
        deduped.append(winner)
        collapsed_count += len(group) - 1
    return deduped, collapsed_count


_CLONE_ERR_CODES = frozenset({400, 401, 403, 404, 410, 429, 500, 502, 503, 504})

_SUPPRESSED_FP_FLAGS = frozenset({
    "prod_redirect",
    "zero_trust_sso_wall",
    "prod_clone",
    "dead_cdn_edge",
    "wildcard_catchall",
    "thin_js_redirect",
    "decommissioned_410",
    "http_on_https_port",
    "s3_access_denied",
    "elb_default_403",
    "waf_bot_challenge",
    "ephemeral_review_503",
    "origin_down_521",
    "bad_gateway_502",
    "bare_json_403",
    "http_edge_redirect",
    "spa_catchall_shell",
    "login_gate_redirect",
    "cf_s3_edge_403",
    "bare_edge_403",
    "bare_empty_401",
    "cpanel_login",
    "parked_domain",
    "akamai_edge_403",
    "bare_json_401",
    "iis_default_page",
    "origin_cert_526",
    "sanitized_problem_500",
    "akamai_edge_503",
    "protocol_block_505",
})


def _normalize_url_key(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        p = urlparse(raw)
        scheme = (p.scheme or "").lower()
        host = (p.hostname or "").lower()
        port = p.port
        default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        netloc = host if (not port or default_port) else f"{host}:{port}"
        path = p.path or ""
        if path != "/":
            path = path.rstrip("/")
        else:
            path = ""
        qs = f"?{p.query}" if p.query else ""
        if scheme and netloc:
            return f"{scheme}://{netloc}{path}{qs}"
    except Exception:
        pass
    return raw.rstrip("/")


def _geo_brand_stem(host: str) -> str:
    import common

    h = (host or "").strip().lower().strip(".")
    root = common.extract_root_domain(h)
    if not h or not root or "." not in root:
        return ""
    brand = root.split(".", 1)[0]
    if h == root:
        return brand
    suffix = "." + root
    if h.endswith(suffix):
        prefix = h[: -len(suffix)]
        return f"{prefix}.{brand}" if prefix else brand
    return ""


def _collapse_clone_groups(
    items: List[Dict[str, Any]],
    key_fn,
) -> Tuple[List[Dict[str, Any]], int]:
    grouped: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = {}
    passthrough: List[Dict[str, Any]] = []
    for item in items:
        k = key_fn(item)
        if k is None:
            passthrough.append(item)
        else:
            grouped.setdefault(k, []).append(item)

    out: List[Dict[str, Any]] = list(passthrough)
    collapsed = 0
    for group in grouped.values():
        if len(group) == 1:
            out.append(group[0])
            continue
        group_sorted = sorted(
            group,
            key=lambda it: (
                int(it.get("tier_rank") or 9),
                -float(it.get("priority_score") or 0),
                0 if ".com/" in (it.get("target_url", "") + "/") or it.get("target_url", "").endswith(".com") else 1,
                len(str(it.get("target_url") or "")),
            ),
        )
        winner = dict(group_sorted[0])
        siblings = list(winner.get("sibling_urls") or [])
        for extra in group_sorted[1:]:
            u = str(extra.get("target_url") or "")
            if u and u not in siblings:
                siblings.append(u)
            for s_u in extra.get("sibling_urls") or []:
                if s_u and s_u not in siblings:
                    siblings.append(s_u)
        if siblings:
            winner["sibling_urls"] = siblings[:10]
            winner["collapsed_clones"] = int(winner.get("collapsed_clones") or 0) + (len(group) - 1)
        out.append(winner)
        collapsed += len(group) - 1
    return out, collapsed


def _err_clone_sig(handle: str, sig_row: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
    sc = sig_row.get("status_code")
    clen = sig_row.get("content_length")
    clen_int = int(clen) if isinstance(clen, (int, float)) else None
    if sc in _CLONE_ERR_CODES and clen_int is not None and clen_int > 0:
        title = str(sig_row.get("title") or "").strip().lower()
        server = str(sig_row.get("server") or "").strip().lower()
        return ("err", handle, sc, clen_int, title, server)
    return None


def _env_clone_200_sig(handle: str, turl: str, sig_row: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
    sc = sig_row.get("status_code")
    if sc == 200:
        chash = str(sig_row.get("content_hash") or "").strip()
        clen = sig_row.get("content_length")
        clen_int = int(clen) if isinstance(clen, (int, float)) else None
        title = str(sig_row.get("title") or "").strip().lower()
        server = str(sig_row.get("server") or "").strip().lower()
        path = (urlparse(turl).path or "").rstrip("/")
        if chash:
            return ("hash200", handle, path, sc, chash)
        if clen_int is not None and clen_int >= 512 and (title or server):
            return ("len200", handle, path, sc, title, server, clen_int)
    return None


def _deduplicate_response_clones(
    candidates: List[Dict[str, Any]],
    pot_map: Dict[Tuple[str, str], Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], int]:
    """Collapse regional ccTLD mirrors & identical error/WAF clone responses per program."""

    def _sig_meta(item: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
        handle = str(item.get("program_handle") or "").strip().lower()
        turl = str(item.get("target_url") or "")
        return handle, turl, pot_map.get((handle, turl), {})

    def _geo_key(item: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
        handle, turl, sig_row = _sig_meta(item)
        sc = sig_row.get("status_code")
        if sc is None:
            return None
        clen = sig_row.get("content_length")
        clen_int = int(clen) if isinstance(clen, (int, float)) else None
        title = str(sig_row.get("title") or "").strip().lower()
        server = str(sig_row.get("server") or "").strip().lower()
        tier_rank = int(item.get("tier_rank") or 9)
        p = urlparse(turl)
        host = (p.hostname or "").strip().lower()
        scheme = (p.scheme or "https").lower()
        port = p.port or (443 if scheme == "https" else 80)
        path = (p.path or "").rstrip("/")
        stem = _geo_brand_stem(host)
        clen_bucket = (clen_int // 64) if clen_int is not None else None
        if stem and ((sc in _CLONE_ERR_CODES) or (tier_rank >= 5 and clen_int is not None and (server or title))):
            return ("geo", handle, stem, scheme, port, path, sc, server, title, clen_bucket)
        return None

    def _err_key(item: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
        handle, _, sig_row = _sig_meta(item)
        if int(item.get("tier_rank") or 9) < 5:
            return None
        return _err_clone_sig(handle, sig_row)

    def _host_multiport_key(item: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
        handle, turl, sig_row = _sig_meta(item)
        sc = sig_row.get("status_code")
        clen = sig_row.get("content_length")
        clen_int = int(clen) if isinstance(clen, (int, float)) else None
        tier_rank = int(item.get("tier_rank") or 9)
        if tier_rank >= 5 and sc in _CLONE_ERR_CODES and clen_int is not None:
            p = urlparse(turl)
            host = (p.hostname or "").strip().lower()
            path = (p.path or "").rstrip("/")
            title = str(sig_row.get("title") or "").strip().lower()
            server = str(sig_row.get("server") or "").strip().lower()
            if host:
                return ("hostport", handle, host, path, sc, title, server, clen_int // 64)
        return None

    def _env_clone_200_key(item: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
        handle, turl, sig_row = _sig_meta(item)
        if int(item.get("tier_rank") or 9) < 5:
            return None
        return _env_clone_200_sig(handle, turl, sig_row)

    stage1, c1 = _collapse_clone_groups(candidates, _geo_key)
    stage2, c2 = _collapse_clone_groups(stage1, _err_key)
    stage3, c3 = _collapse_clone_groups(stage2, _host_multiport_key)
    stage4, c4 = _collapse_clone_groups(stage3, _env_clone_200_key)
    return stage4, c1 + c2 + c3 + c4


def _load_potential_map(potential_path: Path) -> Dict[Tuple[str, str], Dict[str, Any]]:
    mapping: Dict[Tuple[str, str], Dict[str, Any]] = {}
    if not potential_path.is_file():
        return mapping
    for line in potential_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        prog = str(row.get("program") or "").strip().lower()
        url = str(row.get("url") or "").strip()
        if prog and url:
            mapping[(prog, url)] = row
    return mapping


def _find_matching_draft(prog_dir: Path, target_url: str, declared_path: str = "") -> str:
    if declared_path:
        dp = Path(declared_path)
        if dp.is_file():
            return str(dp)
    drafts_dir = prog_dir / "reports_ready"
    if not drafts_dir.is_dir():
        return ""
    for md in sorted(drafts_dir.glob("*.md")):
        try:
            txt = md.read_text(encoding="utf-8", errors="ignore")[:1800]
            if f"**Affected Asset:** {target_url}" in txt:
                return str(md)
        except Exception:
            continue
    return ""


def export_pending_queue(
    *,
    recon_dir: Optional[Path] = None,
    out_dir: Optional[Path] = None,
    memory_db_path: Optional[Path] = None,
    program_handle: Optional[str] = None,
    limit: int = 50,
    min_cognitive_priority: float = 4.0,
    include_top_potential: bool = True,
    exclude_blocked: bool = False,
) -> Dict[str, Any]:
    """
    Collect unverified AI findings (`agent_reports.jsonl`, `reports_ready/*.md`,
    `cognitive_handoffs.jsonl`, and optional top AI-annotated `potential.jsonl` targets)
    into `field_queue.jsonl` and `field_queue.md` for an external Technical Field Model.
    """
    import common

    rdir = _resolve_run_subdir(recon_dir, "recon", "RECON")
    odir = _resolve_run_subdir(out_dir, "out", "OUT")
    odir.mkdir(parents=True, exist_ok=True)
    common.harden_permissions(odir, is_dir=True)

    db_path = Path(memory_db_path) if memory_db_path else resolve_default_memory_db_path()
    pot_map = _load_potential_map(odir / "potential.jsonl")
    pot_norm_map: Dict[Tuple[str, str], Dict[str, Any]] = {
        (p_h, _normalize_url_key(p_u)): p_row for (p_h, p_u), p_row in pot_map.items()
    }

    decided_ids: set[str] = set()
    decided_urls: set[Tuple[str, str]] = set()
    decided_https_canon_keys: set[str] = set()
    decided_https_hosts: set[Tuple[str, str]] = set()
    decided_clone_sigs: set[Tuple[Any, ...]] = set()
    blocked_ids: set[str] = set()
    blocked_urls: set[Tuple[str, str]] = set()
    blocked_https_canon_keys: set[str] = set()
    blocked_clone_sigs: set[Tuple[Any, ...]] = set()
    loss_outcomes = {
        FieldOutcome.NOISE_OR_REDIRECT_TRAP.value,
        FieldOutcome.FALSE_POSITIVE.value,
        FieldOutcome.INTENDED_PUBLIC_BEHAVIOR.value,
        FieldOutcome.OUT_OF_SCOPE.value,
        FieldOutcome.DUPLICATE_KNOWN.value,
    }

    def _clone_sigs_for_row(h: str, u: str, srow: Dict[str, Any]) -> List[Tuple[Any, ...]]:
        if not srow:
            return []
        sigs: List[Tuple[Any, ...]] = []
        ek = _err_clone_sig(h, srow)
        if ek is not None:
            sigs.append(ek)
        k200 = _env_clone_200_sig(h, u, srow)
        if k200 is not None:
            sigs.append(k200)
        return sigs

    if db_path.is_file():
        fb_store = MemoryStore(db_path=db_path)
        decided_ids = fb_store.list_feedback_ids(
            exclude_outcomes=(FieldOutcome.INCONCLUSIVE_BLOCKED.value,)
        )
        for rec in fb_store.list_feedback_records(limit=5000):
            rec_prog = str(rec.get("program_handle") or "").strip().lower()
            turl_rec = str(rec.get("target_url") or "").strip()
            norm_rec = _normalize_url_key(turl_rec)
            fid_rec = str(rec.get("finding_id") or "").strip()
            rec_row = pot_map.get((rec_prog, turl_rec)) or pot_norm_map.get((rec_prog, norm_rec), {})
            if rec.get("outcome") == FieldOutcome.INCONCLUSIVE_BLOCKED.value:
                if fid_rec:
                    blocked_ids.add(fid_rec)
                if rec_prog and norm_rec:
                    blocked_urls.add((rec_prog, norm_rec))
                if turl_rec.lower().startswith("https://"):
                    is_web_b, ckey_b, _ = _canonical_web_twin_info(rec_prog, turl_rec)
                    if is_web_b:
                        blocked_https_canon_keys.add(ckey_b)
                for csig in _clone_sigs_for_row(rec_prog, turl_rec, rec_row):
                    blocked_clone_sigs.add(csig)
                continue
            if rec_prog and norm_rec:
                decided_urls.add((rec_prog, norm_rec))
            if turl_rec.lower().startswith("https://"):
                is_web, ckey, _ = _canonical_web_twin_info(rec_prog, turl_rec)
                if is_web:
                    decided_https_canon_keys.add(ckey)
                dec_host = (urlparse(turl_rec).hostname or "").strip().lower()
                if rec_prog and dec_host:
                    decided_https_hosts.add((rec_prog, dec_host))
            if rec.get("outcome") in loss_outcomes:
                for csig in _clone_sigs_for_row(rec_prog, turl_rec, rec_row):
                    decided_clone_sigs.add(csig)

    target_prog = (program_handle or "").strip().lower()

    candidates: List[Dict[str, Any]] = []
    seen_program_urls = set()
    skipped_decided = 0
    skipped_blocked = 0
    skipped_non_routable = 0
    skipped_out_of_scope = 0
    skipped_cross_clones = 0
    prog_record_cache: Dict[str, Any] = {}
    tjson_path = odir / "targets.jsonl"
    if tjson_path.is_file():
        for line in tjson_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                trec = json.loads(line)
            except Exception:
                continue
            h_low = str(trec.get("handle") or "").strip().lower()
            if h_low:
                prog_record_cache[h_low] = trec

    def _get_prog_rec(handle: str, target_url: str = ""):
        rec = prog_record_cache.get(handle)
        if rec is not None:
            return rec
        if prog_record_cache and target_url:
            for candidate_rec in prog_record_cache.values():
                if common.is_host_in_program_scope(target_url, candidate_rec)[0]:
                    return candidate_rec
        return None

    from pipeline.rank_targets import classify_target_quality

    def _effective_fp_flags(sig_r: Dict[str, Any]) -> set[str]:
        flags = set(sig_r.get("fp_flags") or [])
        if sig_r and sig_r.get("url"):
            try:
                flags.update(classify_target_quality(sig_r).get("flags") or ())
            except Exception:
                pass
        return flags

    def _skip_status(handle: str, turl: str, fid: str, tier_rank: int = 7) -> str:
        norm_u = _normalize_url_key(turl)
        if fid in decided_ids or (handle, norm_u) in decided_urls:
            return "decided"
        if exclude_blocked and (fid in blocked_ids or (handle, norm_u) in blocked_urls):
            return "blocked"
        sig_r = pot_map.get((handle, turl)) or pot_norm_map.get((handle, norm_u), {})
        if tier_rank >= 5 and sig_r:
            fin_u = str(sig_r.get("final_url") or "").strip()
            if fin_u:
                fin_norm = _normalize_url_key(fin_u)
                if (handle, fin_norm) in decided_urls:
                    return "decided"
                fin_host = (urlparse(fin_u).hostname or "").strip().lower()
                orig_host_l = (urlparse(turl).hostname or "").strip().lower()
                if turl.lower().startswith("http://") and fin_u.lower().startswith("https://") and fin_host == orig_host_l and (handle, orig_host_l) in decided_https_hosts:
                    return "decided"
            csigs = _clone_sigs_for_row(handle, turl, sig_r)
            if any(c in decided_clone_sigs for c in csigs):
                return "clone_decided"
            if exclude_blocked and any(c in blocked_clone_sigs for c in csigs):
                return "blocked"
        prog_rec = _get_prog_rec(handle, turl)
        bounty_strict = bool(os.environ.get("ARCHRECON_BOUNTY_ONLY") == "1" or common.CONFIG.get("bounty_only"))
        scope_fn = common.is_host_bounty_eligible if bounty_strict else common.is_host_in_program_scope
        if not scope_fn(turl, prog_rec, fail_closed_on_missing=bool(prog_record_cache))[0]:
            return "out_of_scope"
        t_host = (urlparse(turl).hostname or "").strip().lower()
        if t_host not in ("127.0.0.1", "::1", "localhost"):
            if common.is_non_routable_ip(t_host):
                return "non_routable"
            if any(common.is_non_routable_ip(ip) for ip in (sig_r.get("resolved_ips") or [])):
                return "non_routable"
        return ""

    if rdir.is_dir():
        for prog_dir in sorted(rdir.iterdir()):
            if not prog_dir.is_dir():
                continue
            handle = prog_dir.name.lower()
            if target_prog and handle != target_prog:
                continue

            # 1. AgentBrain verified/proposed vulnerability reports (highest tier)
            agent_file = prog_dir / "agent_reports.jsonl"
            if agent_file.is_file():
                for line in agent_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    verdict = str(rec.get("verdict") or "INFORMATIONAL").upper()
                    vulns = [v for v in (rec.get("vulnerabilities") or []) if isinstance(v, dict)]
                    if verdict == "FALSE_POSITIVE" or (verdict in ("INFORMATIONAL", "LOW") and not vulns):
                        continue
                    turl = str(rec.get("target_url") or "").strip()
                    if not turl:
                        continue
                    first_type = str(vulns[0].get("type") if vulns else "general")
                    vclass = normalize_vuln_class(first_type)
                    fid = str(rec.get("finding_id") or compute_finding_id(handle, turl, vclass, kind="ag"))
                    seen_program_urls.add((handle, turl))
                    draft_p = _find_matching_draft(prog_dir, turl, str(rec.get("draft_path") or ""))
                    tier_rank = (
                        1 if draft_p else (2 if verdict == "CRITICAL" else (3 if verdict == "HIGH" else 4))
                    )
                    skip_why = _skip_status(handle, turl, fid, tier_rank=tier_rank)
                    if skip_why == "decided":
                        skipped_decided += 1
                        continue
                    if skip_why == "clone_decided":
                        skipped_cross_clones += 1
                        continue
                    if skip_why == "blocked":
                        skipped_blocked += 1
                        continue
                    if skip_why == "non_routable":
                        skipped_non_routable += 1
                        continue
                    if skip_why == "out_of_scope":
                        skipped_out_of_scope += 1
                        continue
                    sig_row = pot_map.get((handle, turl)) or pot_norm_map.get((handle, _normalize_url_key(turl)), {})
                    tags = extract_feedback_signal_tags(
                        signals=sig_row,
                        reasons=sig_row.get("reasons"),
                        vuln_class=vclass,
                        target_url=turl,
                    )
                    poc_curl = str((vulns[0].get("poc_curl") if vulns else "") or "")
                    candidates.append({
                        "finding_id": fid,
                        "source_kind": "agent_report",
                        "tier_rank": tier_rank,
                        "program_handle": handle,
                        "target_url": turl,
                        "root_domain": common.extract_root_domain(urlparse(turl).hostname or ""),
                        "vuln_class": vclass,
                        "severity": verdict,
                        "verdict": verdict,
                        "confidence": float(rec.get("confidence") or 0.0),
                        "priority_score": float(rec.get("initial_priority_score") or sig_row.get("score") or 0.0),
                        "summary": redact_sensitive_text(str(rec.get("summary") or "")[:400]),
                        "recommended_title": redact_sensitive_text(str(rec.get("recommended_bounty_report_title") or "")[:160]),
                        "attack_chain": [redact_sensitive_text(str(s))[:140] for s in (rec.get("attack_chain") or [])[:4]],
                        "poc_curl": redact_sensitive_text(poc_curl[:800]),
                        "suggested_next_actions": "",
                        "signal_tags": tags,
                        "draft_path": draft_p,
                        "source_model": str(rec.get("model_used") or ""),
                        **({"cert_invalid": True} if sig_row.get("cert_invalid") else {}),
                    })

            # 2. RecursiveOrchestrator cognitive leads (when not superseded by an AgentReport)
            cog_file = prog_dir / "cognitive_handoffs.jsonl"
            if cog_file.is_file():
                for line in cog_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    turl = str(rec.get("target") or "").strip()
                    if not turl or (handle, turl) in seen_program_urls:
                        continue
                    strat = str(rec.get("strategy") or "EXPLORATION").upper()
                    prio = float(rec.get("priority") or 0.0)
                    if strat == "DISCARD" or prio < float(min_cognitive_priority):
                        continue
                    sig_row = pot_map.get((handle, turl)) or pot_norm_map.get((handle, _normalize_url_key(turl)), {})
                    if any(fp in _SUPPRESSED_FP_FLAGS for fp in _effective_fp_flags(sig_row)):
                        continue
                    key_findings = [str(k) for k in (rec.get("key_findings") or [])[:4]]
                    inferred_vc = normalize_vuln_class(
                        " ".join(list(rec.get("trigger_flags") or []) + key_findings + [str(rec.get("summary") or "")])
                    )
                    fid = str(rec.get("finding_id") or compute_finding_id(handle, turl, inferred_vc, kind="cog"))
                    seen_program_urls.add((handle, turl))
                    tier_rank = 5 if strat == "EXPLOITATION" else 6
                    skip_why = _skip_status(handle, turl, fid, tier_rank=tier_rank)
                    if skip_why == "decided":
                        skipped_decided += 1
                        continue
                    if skip_why == "clone_decided":
                        skipped_cross_clones += 1
                        continue
                    if skip_why == "blocked":
                        skipped_blocked += 1
                        continue
                    if skip_why == "non_routable":
                        skipped_non_routable += 1
                        continue
                    if skip_why == "out_of_scope":
                        skipped_out_of_scope += 1
                        continue
                    tags = extract_feedback_signal_tags(
                        signals=sig_row,
                        reasons=sig_row.get("reasons"),
                        vuln_class=inferred_vc,
                        target_url=turl,
                    )
                    rank_score = float(sig_row.get("score") or (prio * 12.0))
                    candidates.append({
                        "finding_id": fid,
                        "source_kind": "cognitive_lead",
                        "tier_rank": tier_rank,
                        "program_handle": handle,
                        "target_url": turl,
                        "root_domain": common.extract_root_domain(urlparse(turl).hostname or ""),
                        "vuln_class": inferred_vc,
                        "severity": "HIGH" if strat == "EXPLOITATION" else "MEDIUM",
                        "verdict": strat,
                        "confidence": float(rec.get("confidence") or 0.0),
                        "priority_score": round(rank_score, 2),
                        "summary": redact_sensitive_text(str(rec.get("summary") or "")[:400]),
                        "recommended_title": "",
                        "attack_chain": key_findings,
                        "poc_curl": "",
                        "suggested_next_actions": redact_sensitive_text(str(rec.get("suggested_next_actions") or "")[:300]),
                        "signal_tags": tags,
                        "draft_path": "",
                        "source_model": str(rec.get("model_used") or ""),
                        **({"cert_invalid": True} if sig_row.get("cert_invalid") else {}),
                    })

    # 3. Optional top potential.jsonl candidates not already covered above
    if include_top_potential and pot_map:
        for (handle, turl), sig_row in sorted(pot_map.items(), key=lambda kv: -float(kv[1].get("score") or 0)):
            if target_prog and handle != target_prog:
                continue
            if (handle, turl) in seen_program_urls:
                continue
            if any(fp in _SUPPRESSED_FP_FLAGS for fp in _effective_fp_flags(sig_row)):
                continue
            if str(sig_row.get("ai_strategy") or "").strip().upper() == "DISCARD":
                continue
            if not (sig_row.get("ai_summary") or sig_row.get("llm_reason") or float(sig_row.get("score") or 0) >= 85):
                continue
            inferred_vc = normalize_vuln_class(" ".join(sig_row.get("reasons") or []) + " " + str(sig_row.get("ai_summary") or ""))
            fid = compute_finding_id(handle, turl, inferred_vc, kind="tgt")
            seen_program_urls.add((handle, turl))
            skip_why = _skip_status(handle, turl, fid, tier_rank=7)
            if skip_why == "decided":
                skipped_decided += 1
                continue
            if skip_why == "clone_decided":
                skipped_cross_clones += 1
                continue
            if skip_why == "blocked":
                skipped_blocked += 1
                continue
            if skip_why == "non_routable":
                skipped_non_routable += 1
                continue
            if skip_why == "out_of_scope":
                skipped_out_of_scope += 1
                continue
            tags = extract_feedback_signal_tags(
                signals=sig_row,
                reasons=sig_row.get("reasons"),
                vuln_class=inferred_vc,
                target_url=turl,
            )
            candidates.append({
                "finding_id": fid,
                "source_kind": "ranked_target",
                "tier_rank": 7,
                "program_handle": handle,
                "target_url": turl,
                "root_domain": common.extract_root_domain(urlparse(turl).hostname or ""),
                "vuln_class": inferred_vc,
                "severity": "LEAD",
                "verdict": str(sig_row.get("ai_strategy") or "RANKED"),
                "confidence": float(sig_row.get("confidence") or 0.5),
                "priority_score": float(sig_row.get("score") or 0.0),
                "summary": redact_sensitive_text(str(sig_row.get("ai_summary") or sig_row.get("llm_reason") or ", ".join(sig_row.get("reasons") or [])[:300])),
                "recommended_title": "",
                "attack_chain": [str(k) for k in (sig_row.get("ai_findings") or [])[:3]],
                "poc_curl": "",
                "suggested_next_actions": "",
                "signal_tags": tags,
                "draft_path": "",
                "source_model": "",
                **({"cert_invalid": True} if sig_row.get("cert_invalid") else {}),
            })

    # Filter out HTTP port-twins whose canonical HTTPS twin was already decided,
    # and collapse remaining web port-twins (`:80/:443/:8080/:8443`) into HTTPS-first entries.
    filtered_candidates: List[Dict[str, Any]] = []
    for item in candidates:
        is_web, ckey, pref = _canonical_web_twin_info(item.get("program_handle", ""), item.get("target_url", ""))
        is_http_twin = is_web and pref[0] == 1
        if is_http_twin and int(item.get("tier_rank") or 9) >= 5:
            if ckey in decided_https_canon_keys:
                skipped_decided += 1
                continue
            if exclude_blocked and ckey in blocked_https_canon_keys:
                skipped_blocked += 1
                continue
        filtered_candidates.append(item)

    candidates, skipped_twins = _deduplicate_port_twins(filtered_candidates)
    candidates, batch_skipped_clones = _deduplicate_response_clones(candidates, pot_map)
    skipped_clones = skipped_cross_clones + batch_skipped_clones
    candidates.sort(key=lambda item: (item["tier_rank"], -float(item.get("priority_score") or 0), -float(item.get("confidence") or 0)))

    lim = max(1, int(limit))
    dns_check_cap = max(lim, 150)
    dns_cache: Dict[str, List[str]] = {}
    clean_candidates: List[Dict[str, Any]] = []
    remaining_unchecked: List[Dict[str, Any]] = []
    for idx, item in enumerate(candidates):
        if len(clean_candidates) >= lim and idx >= dns_check_cap:
            remaining_unchecked = candidates[idx:]
            break
        blocked_dns, _ = common.check_host_non_routable(
            str(item.get("target_url") or ""),
            allow_literal_loopback=True,
            dns_cache=dns_cache,
        )
        if blocked_dns:
            skipped_non_routable += 1
            continue
        clean_candidates.append(item)

    selected = clean_candidates[:lim]
    total_pending = len(clean_candidates) + len(remaining_unchecked)

    jsonl_path = odir / "field_queue.jsonl"
    tmp_jl = jsonl_path.with_suffix(".jsonl.tmp")
    tmp_jl.write_text(
        "\n".join(json.dumps(item, ensure_ascii=False) for item in selected) + ("\n" if selected else ""),
        encoding="utf-8",
    )
    common.harden_permissions(tmp_jl)
    tmp_jl.replace(jsonl_path)
    common.harden_permissions(jsonl_path)

    md_lines = [
        "# Field Verification Queue — External Technical Model Handoff",
        "",
        (
            f"Generated: `{now_iso()}` · Pending items: **{len(selected)}** · "
            f"Already evaluated skipped: **{skipped_decided}** · "
            f"Blocked hidden: **{skipped_blocked}** · "
            f"Port-twins collapsed: **{skipped_twins}** · "
            f"Clones collapsed: **{skipped_clones}** · "
            f"Non-routable blocked: **{skipped_non_routable}** · "
            f"Out of scope skipped: **{skipped_out_of_scope}**"
        ),
        "",
        "Submit verdicts via `python3 pipeline/feedback.py record ...` or `python3 pipeline/feedback.py submit-batch --file verdicts.jsonl`.",
        "",
        "| Finding ID | Tier | Program | Target URL | Class | Score | Summary |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in selected:
        twins = item.get("twin_urls") or []
        siblings = item.get("sibling_urls") or []
        extra_notes: List[str] = []
        if twins:
            extra_notes.append(f"+twin: {', '.join(twins[:2])}")
        if siblings:
            extra_notes.append(f"+{len(siblings)} clone(s)")
        twin_note = f" ({'; '.join(extra_notes)})" if extra_notes else ""
        md_lines.append(
            f"| `{item['finding_id']}` | {item['source_kind']} ({item['severity']}) | @{item['program_handle']} | "
            f"{item['target_url']}{twin_note} | `{item['vuln_class']}` | {item['priority_score']} | "
            f"{str(item['summary']).replace('|', '/')[:90]} |"
        )
    md_path = odir / "field_queue.md"
    tmp_md = md_path.with_suffix(".md.tmp")
    tmp_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    common.harden_permissions(tmp_md)
    tmp_md.replace(md_path)
    common.harden_permissions(md_path)

    return {
        "count": len(selected),
        "total_pending": total_pending,
        "skipped_decided": skipped_decided,
        "skipped_blocked": skipped_blocked,
        "skipped_twins": skipped_twins,
        "skipped_clones": skipped_clones,
        "skipped_non_routable": skipped_non_routable,
        "skipped_out_of_scope": skipped_out_of_scope,
        "items": selected,
        "jsonl_path": str(jsonl_path),
        "md_path": str(md_path),
    }


def _lookup_queue_item(finding_id: str, out_dir: Optional[Path] = None) -> Dict[str, Any]:
    qpath = _resolve_run_subdir(out_dir, "out", "OUT") / "field_queue.jsonl"
    if not qpath.is_file():
        return {}
    for line in qpath.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if str(row.get("finding_id") or "") == finding_id:
                return row
        except Exception:
            continue
    return {}


def _lookup_queue_item_by_url(program_handle: str, target_url: str, out_dir: Optional[Path] = None) -> Dict[str, Any]:
    qpath = _resolve_run_subdir(out_dir, "out", "OUT") / "field_queue.jsonl"
    if not qpath.is_file():
        return {}
    prog_l = (program_handle or "").strip().lower()
    norm_u = _normalize_url_key(target_url)
    if not prog_l or not norm_u:
        return {}
    for line in qpath.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if (
                str(row.get("program_handle") or "").strip().lower() == prog_l
                and _normalize_url_key(str(row.get("target_url") or "")) == norm_u
            ):
                return row
        except Exception:
            continue
    return {}


def submit_field_verdict(
    payload: Dict[str, Any],
    *,
    memory_db_path: Optional[Path] = None,
    recon_dir: Optional[Path] = None,
    out_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Validate and commit a field-verification verdict from an external technical agent
    into global `ai_feedback`, audit JSONL, and program `negative_findings` (for penalties).
    """
    import common

    data = dict(payload or {})
    fid = str(data.get("finding_id") or "").strip()
    if not fid:
        turl = str(data.get("target_url") or "").strip()
        prog = str(data.get("program_handle") or "").strip().lower()
        if turl and prog:
            qmeta = _lookup_queue_item_by_url(prog, turl, out_dir=out_dir)
            if qmeta.get("finding_id"):
                fid = str(qmeta["finding_id"])
                data["finding_id"] = fid
                for key in (
                    "root_domain",
                    "vuln_class",
                    "severity",
                    "verdict",
                    "signal_tags",
                    "poc_curl",
                    "source_model",
                    "draft_path",
                ):
                    target_k = "report_path" if key == "draft_path" else key
                    if qmeta.get(key) and not data.get(target_k):
                        data[target_k] = qmeta[key]
    elif not data.get("target_url") or not data.get("program_handle"):
        qmeta = _lookup_queue_item(fid, out_dir=out_dir)
        for key in (
            "program_handle",
            "target_url",
            "root_domain",
            "vuln_class",
            "severity",
            "verdict",
            "signal_tags",
            "poc_curl",
            "source_model",
            "draft_path",
        ):
            target_k = "report_path" if key == "draft_path" else key
            if qmeta.get(key) and not data.get(target_k):
                data[target_k] = qmeta[key]

    if not fid:
        turl = str(data.get("target_url") or "").strip()
        prog = str(data.get("program_handle") or "").strip().lower()
        if not turl or not prog:
            raise ValueError("Either `finding_id` (present in field_queue) or (`program_handle` + `target_url`) is required.")
        data["finding_id"] = compute_finding_id(prog, turl, str(data.get("vuln_class") or "general"))
    elif not str(data.get("target_url") or "").strip():
        raise ValueError(
            f"finding_id '{fid}' was not found in field_queue.jsonl; provide `program_handle` and `target_url`."
        )

    sub = FieldVerdictSubmission(**data)
    meta = OUTCOME_META[sub.outcome.value]
    reward = int(sub.reward_override) if sub.reward_override is not None else int(meta["reward"])
    scope_only = bool(meta["scope_only"])

    prog = (sub.program_handle or "unknown").strip().lower()
    turl = sub.target_url.strip()
    root = (sub.root_domain or common.extract_root_domain(urlparse(turl).hostname or "")).strip().lower()
    vclass = normalize_vuln_class(sub.vuln_class)

    lesson = (sub.reusable_lesson or "").strip()
    if not lesson and reward < 0 and not scope_only:
        lesson = (sub.failure_reason or "").strip()[:240]

    tags = extract_feedback_signal_tags(
        signals={"reasons": sub.signal_tags},
        reasons=sub.signal_tags,
        vuln_class=vclass,
        target_url=turl,
    )

    db_path = Path(memory_db_path) if memory_db_path else resolve_default_memory_db_path()
    global_store = MemoryStore(db_path=db_path)
    saved = global_store.record_feedback(
        finding_id=sub.finding_id,
        program_handle=prog,
        target_url=turl,
        root_domain=root,
        vuln_class=vclass,
        outcome=sub.outcome.value,
        reward=reward,
        scope_only=scope_only,
        severity=sub.severity,
        verdict=sub.verdict,
        signal_tags=tags,
        poc_curl=sub.poc_curl,
        field_evidence=sub.field_evidence,
        failure_reason=sub.failure_reason,
        reusable_lesson=lesson,
        source_model=sub.source_model,
        verifier_model=sub.verifier_model,
        report_path=sub.report_path,
    )

    # Mirror negative verdicts into per-program negative_findings so that asset/route isn't re-explored blindly
    if reward < 0 and turl:
        reason_note = f"[{sub.outcome.value}] {(sub.failure_reason or lesson or 'field rejected')[:220]}"
        rdir = _resolve_run_subdir(recon_dir, "recon", "RECON")
        prog_db = rdir / prog / "recon_memory.db"
        if prog_db.parent.is_dir():
            MemoryStore(db_path=prog_db).record_negative_finding(
                root_domain=root or prog,
                url=turl,
                vuln_class=vclass,
                reason=reason_note,
            )
        else:
            global_store.record_negative_finding(
                root_domain=root or prog,
                url=turl,
                vuln_class=vclass,
                reason=reason_note,
            )

    # Append audit event log under state dir
    state_dir = db_path.parent
    events_path = state_dir / "feedback_events.jsonl"
    event_rec = {
        "ts": now_iso(),
        "finding_id": sub.finding_id,
        "program_handle": prog,
        "target_url": turl,
        "vuln_class": vclass,
        "outcome": sub.outcome.value,
        "reward": reward,
        "scope_only": scope_only,
        "verifier_model": sub.verifier_model,
    }
    with open(events_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(event_rec, ensure_ascii=False) + "\n")
    common.harden_permissions(events_path)

    return saved


def submit_verdict_batch(
    items: Sequence[Dict[str, Any]],
    *,
    memory_db_path: Optional[Path] = None,
    recon_dir: Optional[Path] = None,
    out_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Validate and ingest a batch of field verdicts, isolating malformed entries without halting valid ones."""
    accepted: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    for idx, raw in enumerate(items or []):
        try:
            saved = submit_field_verdict(
                raw,
                memory_db_path=memory_db_path,
                recon_dir=recon_dir,
                out_dir=out_dir,
            )
            accepted.append(saved)
        except Exception as exc:
            errors.append({"index": idx, "finding_id": (raw or {}).get("finding_id", ""), "error": str(exc)})
    return {"accepted": len(accepted), "rejected": len(errors), "results": accepted, "errors": errors}


def load_feedback_context_if_available(
    *,
    vuln_class: Optional[str] = None,
    root_domain: Optional[str] = None,
    signal_tags: Optional[List[str]] = None,
    feedback_store: Optional[MemoryStore] = None,
    min_calibration_samples: Optional[int] = None,
    max_calibration_delta: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Read global exemplars, anti-pattern lessons, and calibration weights ONLY if a store is
    explicitly injected or the global DB already exists on disk (prevents side-effect DB writes).
    """
    store = feedback_store
    if store is None:
        db_path = resolve_default_memory_db_path()
        if not db_path.is_file():
            return {"positive_exemplars": [], "negative_lessons": [], "calibration_map": {}}
        try:
            store = MemoryStore(db_path=db_path)
        except Exception:
            return {"positive_exemplars": [], "negative_lessons": [], "calibration_map": {}}

    try:
        import common
        fb_cfg = common.CONFIG.get("feedback", {}) if isinstance(common.CONFIG, dict) else {}
    except Exception:
        fb_cfg = {}

    min_n = int(min_calibration_samples if min_calibration_samples is not None else fb_cfg.get("min_calibration_samples", 3))
    max_d = int(max_calibration_delta if max_calibration_delta is not None else fb_cfg.get("max_calibration_delta", 20))

    try:
        return {
            "positive_exemplars": store.get_positive_exemplars(vuln_class=vuln_class, signal_tags=signal_tags, limit=3),
            "negative_lessons": store.get_negative_lessons(
                vuln_class=vuln_class, root_domain=root_domain, signal_tags=signal_tags, limit=4
            ),
            "calibration_map": store.get_pattern_calibration(min_samples=min_n, max_abs_delta=max_d),
        }
    except Exception:
        return {"positive_exemplars": [], "negative_lessons": [], "calibration_map": {}}


def format_feedback_hints(
    positive_exemplars: Optional[List[Dict[str, Any]]] = None,
    negative_lessons: Optional[List[Dict[str, Any]]] = None,
    max_chars: int = 900,
) -> str:
    """Format concise reward/penalty guidance block for CognitiveClient & AgentBrain prompts."""
    lines: List[str] = []
    if positive_exemplars:
        lines.append("PROVEN FIELD WINNERS (POSITIVE EXEMPLARS — PRIORITIZE SIMILAR SIGNALS/CHAINS):")
        for ex in positive_exemplars[:3]:
            vc = ex.get("vuln_class") or "general"
            rw = int(ex.get("reward") or 1)
            ev = redact_sensitive_text(str(ex.get("field_evidence") or ex.get("poc_curl") or "")[:140])
            tags = ",".join((ex.get("signal_tags") or [])[:4])
            lines.append(f"  + [{vc} | reward=+{rw} | {tags}] {ev}")

    if negative_lessons:
        lines.append("PENALIZED FIELD ANTI-PATTERNS (CONFIRMED FALSE/NOISE — DO NOT REPEAT):")
        for nl in negative_lessons[:4]:
            vc = nl.get("vuln_class") or "general"
            rw = int(nl.get("reward") or -1)
            rs = redact_sensitive_text(str(nl.get("reusable_lesson") or nl.get("failure_reason") or "")[:150])
            lines.append(f"  - [{vc} | penalty={rw}] {rs}")

    blob = "\n".join(lines).strip()
    return blob[:max_chars] if blob else ""


def apply_signal_calibration(
    signal_tags: Sequence[str],
    calibration_map: Optional[Dict[str, Dict[str, Any]]],
    max_abs_delta: int = 20,
) -> Tuple[int, List[str]]:
    """Apply bounded feedback calibration from historical field outcomes to ranking scores."""
    if not calibration_map or not signal_tags:
        return 0, []

    cap = max(1, int(max_abs_delta))
    raw_sum = 0
    matched: List[str] = []
    for tag in signal_tags:
        entry = calibration_map.get(str(tag).lower())
        if not entry:
            continue
        d = int(entry.get("delta") or 0)
        if d != 0:
            raw_sum += d
            matched.append(f"{tag}({d:+d})")

    if not raw_sum:
        return 0, []
    clamped = max(-cap, min(cap, raw_sum))
    note = f"fb-cal:{clamped:+d}[{','.join(matched[:2])}]"
    return clamped, [note]


def build_verifier_prompt() -> str:
    """Return a ready-to-paste operational protocol for the external Technical Field-Verification Model."""
    outcomes_doc = "\n".join(
        f"  - `{name}` (reward={meta['reward']:+d}): {meta['description']}"
        for name, meta in OUTCOME_META.items()
    )
    return (
        "ARCHRECON TECHNICAL FIELD VERIFICATION PROTOCOL:\n"
        "1. Pull pending findings produced by ArchRecon AI:\n"
        "   `python3 pipeline/feedback.py pending --limit 25 --json`\n"
        "   (or inspect `run/out/field_queue.jsonl` / `run/out/field_queue.md`).\n"
        "2. Verify each candidate live in the field within program scope (replay `poc_curl`, probe exposed surfaces,\n"
        "   check multi-role/BOLA/bypass behavior, verify whether data is intentionally public vs truly vulnerable).\n"
        "3. Submit evidence-backed verdicts using `python3 pipeline/feedback.py submit-batch --file verdicts.jsonl`\n"
        "   (or `python3 pipeline/feedback.py record ...`). Allowed `outcome` values:\n"
        f"{outcomes_doc}\n"
        "4. Requirements:\n"
        "   - Rewarded outcomes (`confirmed_bounty`, `confirmed_valid`, `useful_lead`) MUST include concrete `field_evidence`.\n"
        "   - Penalized outcomes MUST include `failure_reason` + optional generalized `reusable_lesson` so ArchRecon learns globally.\n"
        "   - Use `inconclusive_blocked` (reward 0) for WAF/rate-limit/missing-creds so valid targets are NOT punished.\n"
    )
