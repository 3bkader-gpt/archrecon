"""
ArchRecon Structural SimHash & Live Oracle Verifier (Beast403 Integration).

Replaces naive status/content-length heuristics in 403 bypass verification with:
  1. 64-bit Tag-Skeleton SimHash (blake2b over HTML tag bigrams or normalized text bigrams).
  2. Live per-target Oracle Calibration (blocked baseline, 3x random not-found samples,
     public root page, and optional authorized reference) including SPA catch-all detection.
  3. Five-rung transparent verification ladder producing Verdict, confidence, and reasons.
"""

from __future__ import annotations

import json
import re
import hashlib
from enum import Enum
from html.parser import HTMLParser
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Tuple


_BITS = 64
_MASK = (1 << _BITS) - 1

SAME_ROOM_SIMILARITY = 0.90
SPA_CATCHALL_SIMILARITY = 0.95
BYPASS_CONFIDENCE_THRESHOLD = 0.50

# Multilingual denial / block / auth-wall indicators for visible text & titles.
DENIAL_MARKERS = (
    "forbidden",
    "access denied",
    "not authorized",
    "unauthorized",
    "permission denied",
    "you don't have permission",
    "sign in",
    "log in",
    "login",
    "please authenticate",
    "authentication required",
    "captcha",
    "attention required",
    "cf-browser-verification",
    "challenge-platform",
    "security service to protect",
    "ddos-guard",
    "incapsula",
    "ray id",
    "ممنوع",
    "غير مصرح",
    "غير مصرّح",
    "تسجيل الدخول",
    "ليس لديك صلاحية",
    "الدخول مرفوض",
    "وصول مرفوض",
)

_WAF_SIGNS = (
    ("cf-ray", "cloudflare"),
    ("cloudflare", "cloudflare"),
    ("akamai", "akamai"),
    ("x-akamai", "akamai"),
    ("awselb", "aws-alb"),
    ("aws-alb", "aws-alb"),
    ("x-sucuri", "sucuri"),
    ("incap_ses", "imperva"),
    ("incapsula", "imperva"),
    ("barracuda", "barracuda"),
    ("mod_security", "modsecurity"),
    ("modsecurity", "modsecurity"),
)

_TECH_SIGNS = (
    ("microsoft-iis", "iis"),
    ("asp.net", "iis"),
    ("apache-coyote", "tomcat"),
    ("servlet", "tomcat"),
    ("tomcat", "tomcat"),
    ("jetty", "java"),
    ("nginx", "nginx"),
    ("apache", "apache"),
    ("php", "php"),
    ("express", "node"),
)


class OracleVerdict(str, Enum):
    BLOCKED = "blocked"
    NOT_FOUND = "not_found"
    BYPASS = "bypass"
    INCONCLUSIVE = "inconclusive"


@dataclass
class ResponseFeatures:
    """Structural and semantic fingerprint of an HTTP response."""

    status: int = 0
    length: int = 0
    struct_hash: int = 0
    has_denial_markers: bool = False
    content_type: str = ""
    title: str = ""


@dataclass
class OracleSet:
    """Reference fingerprints captured live per target before judging candidates."""

    blocked: ResponseFeatures
    not_found: List[ResponseFeatures] = field(default_factory=list)
    public: Optional[ResponseFeatures] = None
    authed: Optional[ResponseFeatures] = None
    is_spa: bool = False


@dataclass
class TargetProfile:
    """Lightweight WAF and technology fingerprint from baseline headers."""

    base_url: str = ""
    server: str = ""
    waf: Optional[str] = None
    tech: List[str] = field(default_factory=list)


@dataclass
class OracleDecision:
    """Transparent result of running verify_against_oracles."""

    verdict: OracleVerdict
    confidence: float
    reasons: List[str] = field(default_factory=list)


def _token_hash(token: str) -> int:
    digest = hashlib.blake2b(token.encode("utf-8", "ignore"), digest_size=8).digest()
    return int.from_bytes(digest, "big") & _MASK


def simhash(tokens: List[str]) -> int:
    """Compute a deterministic 64-bit SimHash from structural tokens."""
    if not tokens:
        return 0
    acc = [0] * _BITS
    for tok in tokens:
        h = _token_hash(tok)
        for i in range(_BITS):
            acc[i] += 1 if (h >> i) & 1 else -1
    out = 0
    for i in range(_BITS):
        if acc[i] > 0:
            out |= 1 << i
    return out


def hamming(a: int, b: int) -> int:
    """Hamming distance between two 64-bit fingerprints."""
    return bin(a ^ b).count("1")


def similarity(a: int, b: int) -> float:
    """Normalized structural similarity in [0.0, 1.0]."""
    return 1.0 - hamming(a, b) / _BITS


class _SkeletonParser(HTMLParser):
    """Collects HTML tag order, visible text, and title while ignoring script/style noise."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: List[str] = []
        self.text: List[str] = []
        self.title: str = ""
        self._in_title = False
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        self.tags.append(tag)
        if tag in ("script", "style"):
            self._skip_depth += 1
        if tag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style") and self._skip_depth:
            self._skip_depth -= 1
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        chunk = data.strip()
        if not chunk:
            return
        if self._in_title:
            self.title += chunk
        self.text.append(chunk)


def _extract_raw_parts(resp: Any) -> tuple[int, bytes, Dict[str, str]]:
    """Safely extract status, body bytes, and lowercase headers from Response or MagicMock."""
    raw_status = getattr(resp, "status_code", getattr(resp, "status", 0))
    status = raw_status if isinstance(raw_status, int) else 0

    raw_content = getattr(resp, "content", None)
    raw_text = getattr(resp, "text", None)
    if isinstance(raw_content, (bytes, bytearray)):
        body = bytes(raw_content)
    elif isinstance(getattr(resp, "body", None), (bytes, bytearray)):
        body = bytes(resp.body)
    elif isinstance(raw_text, str):
        body = raw_text.encode("utf-8", "ignore")
    else:
        body = b""

    headers: Dict[str, str] = {}
    raw_headers = getattr(resp, "headers", None)
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            if isinstance(k, str) and isinstance(v, str):
                headers[k.lower()] = v
    elif raw_headers is not None and hasattr(raw_headers, "items"):
        try:
            items = raw_headers.items()
            if isinstance(items, (list, tuple, set)) or type(items).__name__.endswith("_items"):
                for k, v in items:
                    if isinstance(k, str) and isinstance(v, str):
                        headers[k.lower()] = v
        except Exception:
            pass

    return status, body, headers


def _parse_html_skeleton(body_text: str) -> tuple[List[str], str, str]:
    parser = _SkeletonParser()
    try:
        parser.feed(body_text)
    except Exception:
        pass
    return parser.tags, " ".join(parser.text), parser.title


def _structural_tokens(tags: List[str], visible_text: str, raw_text: str) -> List[str]:
    """Generate layout shingles from HTML tags, or digit-normalized word shingles for non-HTML."""
    if len(tags) >= 2:
        # Include coarse tag shingles plus visible text normalization if skeleton is tiny
        tag_shingles = [f"{tags[i]}>{tags[i + 1]}" for i in range(len(tags) - 1)]
        if len(tag_shingles) >= 4:
            return tag_shingles
        norm = re.sub(r"\d", "#", visible_text.lower())
        words = norm.split()
        word_shingles = [f"{words[i]} {words[i + 1]}" for i in range(len(words) - 1)] if len(words) > 1 else words
        return tag_shingles + word_shingles
    basis = visible_text if tags else raw_text
    norm = re.sub(r"\d", "#", basis.lower())
    words = norm.split()
    if len(words) < 2:
        return words
    return [f"{words[i]} {words[i + 1]}" for i in range(len(words) - 1)]


def extract_response_features(resp: Any) -> ResponseFeatures:
    """Convert an HTTP response object into structural ResponseFeatures."""
    status, body, headers = _extract_raw_parts(resp)
    body_text = body.decode("utf-8", "ignore")
    tags, visible_text, title = _parse_html_skeleton(body_text)
    tokens = _structural_tokens(tags, visible_text, body_text)
    struct_hash = simhash(tokens)

    haystack = (visible_text + " " + title).lower() if tags else body_text.lower()
    has_denial = any(marker in haystack for marker in DENIAL_MARKERS)
    ctype = headers.get("content-type", "").split(";")[0].strip().lower()

    return ResponseFeatures(
        status=status,
        length=len(body),
        struct_hash=struct_hash,
        has_denial_markers=has_denial,
        content_type=ctype,
        title=title,
    )


def fingerprint_response(base_url: str, resp: Any) -> TargetProfile:
    """Extract WAF and stack hints from an HTTP response's headers."""
    _, _, headers = _extract_raw_parts(resp)
    blob = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()
    server = headers.get("server", "")

    waf = next((label for sign, label in _WAF_SIGNS if sign in blob), None)
    tech: List[str] = []
    for sign, label in _TECH_SIGNS:
        if sign in blob and label not in tech:
            tech.append(label)

    return TargetProfile(base_url=base_url, server=server, waf=waf, tech=tech)


def detect_spa_catchall(
    nf_features: List[ResponseFeatures],
    pub_feature: Optional[ResponseFeatures],
) -> bool:
    """Detect SPA/catch-all apps where every garbage path returns an identical 2xx shell."""
    if not nf_features or pub_feature is None:
        return False
    if not all(200 <= f.status < 300 for f in nf_features):
        return False
    if not (200 <= pub_feature.status < 300):
        return False
    h0 = nf_features[0].struct_hash
    same_among = all(similarity(h0, f.struct_hash) >= SPA_CATCHALL_SIMILARITY for f in nf_features)
    same_public = similarity(h0, pub_feature.struct_hash) >= SPA_CATCHALL_SIMILARITY
    return same_among and same_public


def build_oracle_set(
    blocked_resp: Any,
    not_found_resps: List[Any],
    public_resp: Optional[Any],
    authed_resp: Optional[Any] = None,
) -> OracleSet:
    """Build an OracleSet from calibrated target probe responses."""
    blocked_f = extract_response_features(blocked_resp)
    nf_features = [extract_response_features(r) for r in not_found_resps if r is not None]
    pub_f = extract_response_features(public_resp) if public_resp is not None else None
    authed_f = extract_response_features(authed_resp) if authed_resp is not None else None
    is_spa = detect_spa_catchall(nf_features, pub_f)
    return OracleSet(
        blocked=blocked_f,
        not_found=nf_features,
        public=pub_f,
        authed=authed_f,
        is_spa=is_spa,
    )


def verify_against_oracles(feat: ResponseFeatures, oracles: OracleSet) -> OracleDecision:
    """
    Evaluate candidate ResponseFeatures through the five-rung Beast403 ladder.
    Returns OracleDecision(verdict, confidence, reasons).
    """
    base_sim = similarity(feat.struct_hash, oracles.blocked.struct_hash)
    nf_sim = max((similarity(feat.struct_hash, nf.struct_hash) for nf in oracles.not_found), default=0.0)
    pub_sim = similarity(feat.struct_hash, oracles.public.struct_hash) if oracles.public is not None else 0.0

    # Rung 0: Non-2xx status is never a confirmed bypass
    if not (200 <= feat.status < 300):
        return OracleDecision(
            OracleVerdict.BLOCKED,
            0.0,
            [f"non-2xx status {feat.status}"],
        )

    # Rung 1: Structurally identical to the blocked baseline (catches soft-200 blocks)
    # Guard: if baseline itself had an empty struct_hash (e.g. empty 403) and candidate has rich body, skip Rung 1.
    if oracles.blocked.struct_hash != 0 and base_sim >= SAME_ROOM_SIMILARITY:
        return OracleDecision(
            OracleVerdict.BLOCKED,
            0.05,
            [f"matches baseline block structure ({base_sim:.0%})"],
        )

    # Rung 2: Host is a SPA catch-all serving the same 2xx shell everywhere
    if oracles.is_spa:
        return OracleDecision(
            OracleVerdict.NOT_FOUND,
            0.05,
            ["target is SPA catch-all; path-based 2xx ignored"],
        )

    # Rung 3: Structurally matches random garbage not-found probes
    if oracles.not_found and nf_sim >= SAME_ROOM_SIMILARITY:
        return OracleDecision(
            OracleVerdict.NOT_FOUND,
            0.05,
            [f"matches not-found sample structure ({nf_sim:.0%})"],
        )

    # Rung 4: Matches public/home page (only when public oracle itself served 2xx/3xx)
    pub_is_public = oracles.public is not None and (200 <= oracles.public.status < 400)
    if pub_is_public and oracles.public.struct_hash != 0 and pub_sim >= SAME_ROOM_SIMILARITY:
        return OracleDecision(
            OracleVerdict.NOT_FOUND,
            0.10,
            [f"matches public/home structure ({pub_sim:.0%}); likely redirect or generic page"],
        )

    # Rung 5: Additive confidence scoring
    # Note: two unrelated 64-bit SimHashes share ~50% bits by random chance, so normalize distinctness against 0.50 floor.
    def _distinctness(sim: float) -> float:
        return min(1.0, max(0.0, (1.0 - sim) * 2.0))

    reasons: List[str] = [f"status {feat.status} survived reject rungs"]
    confidence = 0.45

    d_block = _distinctness(base_sim) if oracles.blocked.struct_hash != 0 else 1.0
    d_nf = _distinctness(nf_sim) if oracles.not_found else 1.0
    confidence += 0.25 * d_block + 0.15 * d_nf
    reasons.append(f"distinct from block ({d_block:.0%}) and not-found ({d_nf:.0%})")

    # Gated denial check: denial words paired with moderate/high block similarity indicate soft block
    if feat.has_denial_markers and base_sim >= 0.70:
        confidence -= 0.20
        reasons.append(f"denial markers with block similarity ({base_sim:.0%})")

    if pub_is_public and 0.80 <= pub_sim < SAME_ROOM_SIMILARITY:
        confidence -= 0.10
        reasons.append(f"partially resembles public page ({pub_sim:.0%})")

    if oracles.authed is not None and oracles.authed.struct_hash != 0:
        authed_sim = similarity(feat.struct_hash, oracles.authed.struct_hash)
        if authed_sim >= SAME_ROOM_SIMILARITY:
            confidence += 0.25
            reasons.append(f"matches authorized response structure ({authed_sim:.0%})")

    if feat.length == 0:
        confidence -= 0.45
        reasons.append("empty body (0B)")
    elif feat.length < 64:
        confidence -= 0.20
        reasons.append(f"small body ({feat.length}B)")

    confidence = max(0.0, min(1.0, round(confidence, 3)))
    verdict = OracleVerdict.BYPASS if confidence >= BYPASS_CONFIDENCE_THRESHOLD else OracleVerdict.INCONCLUSIVE
    return OracleDecision(verdict=verdict, confidence=confidence, reasons=reasons)


class AuthzVerdict(str, Enum):
    BYPASSED = "bypassed"
    ENFORCED = "enforced"
    PUBLIC_ENDPOINT = "public_endpoint"
    EMPTY_FILTER = "empty_filter"
    SOFT_DENIAL = "soft_denial"
    WAF_BLOCKED = "waf_blocked"
    REVIEW = "review"


@dataclass
class AuthzDecision:
    """Three-state cross-identity/cross-tenant authorization verdict (Authz-ExeC pattern)."""

    verdict: AuthzVerdict
    confidence: float
    reasons: List[str] = field(default_factory=list)
    json_key_similarity: float = 0.0
    body_similarity: float = 0.0
    canary_hit: str = ""


_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_EPOCH_RE = re.compile(r"\b1[5-9]\d{8}(?:\d{3})?\b")
_HEX_TRACE_RE = re.compile(r"\b[0-9a-f]{16,64}\b", re.I)
_TOKEN_PARAM_RE = re.compile(
    r'("(?:csrf|xsrf|nonce|request_id|trace_id|correlation_id|timestamp|ts|_t)"\s*:\s*)"[^"]{4,120}"',
    re.I,
)


def normalize_response_body(text: str) -> str:
    """Strip volatile timestamps, UUIDs, nonces, and trace IDs before structural comparison."""
    s = str(text or "")
    s = _ISO_TS_RE.sub("<TS>", s)
    s = _UUID_RE.sub("<UUID>", s)
    s = _EPOCH_RE.sub("<EPOCH>", s)
    s = _TOKEN_PARAM_RE.sub(r'\1"<VOLATILE>"', s)
    s = _HEX_TRACE_RE.sub("<HEX>", s)
    return " ".join(s.split())


def extract_json_keyset(text: str, max_depth: int = 5) -> FrozenSet[str]:
    """Extract dotted key-paths from JSON responses for schema similarity checks."""
    try:
        parsed = json.loads(text)
    except Exception:
        return frozenset()

    keys: set[str] = set()

    def _walk(node: Any, prefix: str, depth: int) -> None:
        if depth > max_depth or len(keys) >= 200:
            return
        if isinstance(node, dict):
            for k, v in list(node.items())[:60]:
                p = f"{prefix}.{k}" if prefix else str(k)
                keys.add(p)
                _walk(v, p, depth + 1)
        elif isinstance(node, list) and node:
            _walk(node[0], f"{prefix}[]" if prefix else "[]", depth + 1)

    _walk(parsed, "", 0)
    return frozenset(keys)


def _jaccard_similarity(a: FrozenSet[str], b: FrozenSet[str]) -> float:
    if not a and not b:
        return 0.0
    if not a or not b:
        return 0.0
    return len(a & b) / float(len(a | b))


def is_empty_collection_or_null(text: str) -> bool:
    """Detect empty row-level filter outputs ([], {}, null, count=0, total=0, empty data)."""
    stripped = (text or "").strip()
    if not stripped:
        return True
    try:
        parsed = json.loads(stripped)
    except Exception:
        return False
    if parsed is None or parsed == [] or parsed == {}:
        return True
    if isinstance(parsed, dict):
        if len(parsed) == 1:
            only_val = next(iter(parsed.values()))
            if only_val in (None, [], {}, 0):
                return True
        if parsed.get("total") == 0 or parsed.get("count") == 0:
            for col_k in ("items", "data", "results", "records", "rows"):
                if col_k in parsed and not parsed[col_k]:
                    return True
        if any(k in parsed and parsed[k] == [] for k in ("items", "data", "results", "records")):
            non_meta = [v for k, v in parsed.items() if k not in ("items", "data", "results", "records", "total", "count", "page", "limit", "ok", "success")]
            if not non_meta:
                return True
    return False


def _norm_struct_hash(body_text: str) -> Tuple[int, bool]:
    norm = normalize_response_body(body_text)
    tags, visible_text, title = _parse_html_skeleton(norm)
    tokens = _structural_tokens(tags, visible_text, norm)
    hay = (visible_text + " " + title).lower() if tags else norm.lower()
    has_denial = any(m in hay for m in DENIAL_MARKERS)
    return simhash(tokens), has_denial


def verify_three_state_authz(
    priv_a: Any,
    sec_b: Any,
    unauth_c: Any = None,
    canary_markers: Optional[List[str]] = None,
) -> AuthzDecision:
    """
    Three-State Authorization Differential Engine (privileged A vs secondary B vs unauth C).
    Eliminates false positives from public endpoints, row-level empty results, soft-200 denials,
    and dynamic nonces/timestamps.
    """
    st_a, raw_a, _ = _extract_raw_parts(priv_a)
    st_b, raw_b, _ = _extract_raw_parts(sec_b)
    body_a = raw_a.decode("utf-8", "ignore")
    body_b = raw_b.decode("utf-8", "ignore")

    if not (200 <= st_a < 300):
        return AuthzDecision(AuthzVerdict.REVIEW, 0.0, [f"privileged baseline returned HTTP {st_a}"])

    if st_b in (429, 502, 503):
        return AuthzDecision(AuthzVerdict.WAF_BLOCKED, 0.0, [f"secondary identity blocked/throttled (HTTP {st_b})"])
    if st_b in (401, 403, 404) or not (200 <= st_b < 300):
        return AuthzDecision(AuthzVerdict.ENFORCED, 0.05, [f"secondary identity denied (HTTP {st_b})"])

    hash_a, denial_a = _norm_struct_hash(body_a)
    hash_b, denial_b = _norm_struct_hash(body_b)
    keys_a = extract_json_keyset(body_a)
    keys_b = extract_json_keyset(body_b)
    body_sim_ab = similarity(hash_a, hash_b) if (hash_a and hash_b) else 0.0
    key_sim_ab = _jaccard_similarity(keys_a, keys_b)

    body_c = ""
    st_c = 0
    denial_c = True
    body_sim_ac = 0.0
    key_sim_ac = 0.0
    if unauth_c is not None:
        st_c, raw_c, _ = _extract_raw_parts(unauth_c)
        body_c = raw_c.decode("utf-8", "ignore")
        if 200 <= st_c < 300:
            hash_c, denial_c = _norm_struct_hash(body_c)
            keys_c = extract_json_keyset(body_c)
            body_sim_ac = similarity(hash_a, hash_c) if (hash_a and hash_c) else 0.0
            key_sim_ac = _jaccard_similarity(keys_a, keys_c)
            if not denial_c and not is_empty_collection_or_null(body_c) and (key_sim_ac >= 0.85 or body_sim_ac >= 0.85):
                return AuthzDecision(
                    verdict=AuthzVerdict.PUBLIC_ENDPOINT,
                    confidence=0.0,
                    reasons=[f"unauthenticated request matched privileged baseline (key_sim={key_sim_ac:.0%}, body_sim={body_sim_ac:.0%})"],
                    json_key_similarity=round(key_sim_ab, 3),
                    body_similarity=round(body_sim_ab, 3),
                )

    for canary in (canary_markers or []):
        c_str = str(canary or "").strip()
        if c_str and len(c_str) >= 3 and c_str in body_b and c_str not in body_c:
            return AuthzDecision(
                verdict=AuthzVerdict.BYPASSED,
                confidence=0.96,
                reasons=[f"cross-tenant canary marker leaked in secondary identity (HTTP {st_b})"],
                json_key_similarity=round(key_sim_ab, 3),
                body_similarity=round(body_sim_ab, 3),
                canary_hit=c_str[:40],
            )

    if denial_b and not denial_a:
        return AuthzDecision(
            verdict=AuthzVerdict.SOFT_DENIAL,
            confidence=0.05,
            reasons=["secondary 2xx contains denial markers (soft access-denied)"],
            json_key_similarity=round(key_sim_ab, 3),
            body_similarity=round(body_sim_ab, 3),
        )

    if is_empty_collection_or_null(body_b) and not is_empty_collection_or_null(body_a):
        return AuthzDecision(
            verdict=AuthzVerdict.EMPTY_FILTER,
            confidence=0.05,
            reasons=["secondary 2xx returned empty collection/null (row-level isolation active)"],
            json_key_similarity=round(key_sim_ab, 3),
            body_similarity=round(body_sim_ab, 3),
        )

    if key_sim_ab >= 0.75 or body_sim_ab >= 0.82:
        conf = round(min(0.95, max(key_sim_ab, body_sim_ab)), 3)
        return AuthzDecision(
            verdict=AuthzVerdict.BYPASSED,
            confidence=conf,
            reasons=[
                f"secondary identity replicated privileged structure (key_sim={key_sim_ab:.0%}, body_sim={body_sim_ab:.0%})"
                + (f"; unauth HTTP {st_c}" if unauth_c is not None else "")
            ],
            json_key_similarity=round(key_sim_ab, 3),
            body_similarity=round(body_sim_ab, 3),
        )

    return AuthzDecision(
        verdict=AuthzVerdict.ENFORCED if (key_sim_ab < 0.35 and body_sim_ab < 0.65) else AuthzVerdict.REVIEW,
        confidence=0.15 if (key_sim_ab < 0.35 and body_sim_ab < 0.65) else 0.45,
        reasons=[f"divergent secondary 2xx (key_sim={key_sim_ab:.0%}, body_sim={body_sim_ab:.0%})"],
        json_key_similarity=round(key_sim_ab, 3),
        body_similarity=round(body_sim_ab, 3),
    )
