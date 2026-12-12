"""
Staging-to-Production Source Map Cross-Referencing Engine (Phase 13.3).

When `.map` files are exposed on ANY host (commonly staging/dev/qa/uat),
indexes normalized bundle names, source file trees, and extracted endpoints
into MemoryStore (`sourcemap_index`). Production minified JS bundles whose
`.map` files are blocked can then retrieve recovered routes & module structure
without brute-forcing production.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import extract_root_domain  # noqa: E402

_HASH_SEGMENT_RE = re.compile(
    r"(?:[.-][a-f0-9]{6,32}(?=[.-](?:js|mjs|css|chunk|bundle))|\.[a-f0-9]{6,32}$)",
    re.I,
)


def normalize_bundle_name(url_or_name: str) -> str:
    """Normalize webpack/vite hashed JS bundle names (e.g., `app.8f1a2b3c.js` -> `app.js`)."""
    raw = str(url_or_name or "").strip().split("?", 1)[0].split("#", 1)[0]
    name = raw.rsplit("/", 1)[-1].lower()
    if name.endswith(".map"):
        name = name[:-4]
    norm = _HASH_SEGMENT_RE.sub("", name)
    return norm or name or "bundle.js"


def compute_sourcemap_chunk_hash(sources: List[str], endpoints: List[str]) -> str:
    """Compute stable structural fingerprint from normalized source paths + API endpoints."""
    src_norm = sorted(str(s).strip().lstrip("./") for s in (sources or [])[:40])
    ep_norm = sorted(str(e).strip() for e in (endpoints or [])[:40])
    blob = "|".join(src_norm) + "||" + "|".join(ep_norm)
    return hashlib.sha256(blob.encode("utf-8", errors="ignore")).hexdigest()[:24]


def index_parsed_sourcemap(
    js_url: str,
    map_url: str,
    sources: List[str],
    endpoints: List[str],
    program_handle: str = "",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Index a parsed source map cleanly into MemoryStore."""
    from ai.memory_store import MemoryStore

    bundle_norm = normalize_bundle_name(js_url or map_url)
    root_dom = extract_root_domain(js_url or map_url)
    chunk_hash = compute_sourcemap_chunk_hash(sources, endpoints)

    if root_dom and bundle_norm:
        MemoryStore(db_path=db_path).record_sourcemap_index(
            root_domain=root_dom,
            program_handle=program_handle or "unknown",
            source_url=map_url or js_url,
            bundle_name_norm=bundle_norm,
            chunk_hash=chunk_hash,
            sources=sources,
            endpoints=endpoints,
        )

    return {
        "root_domain": root_dom,
        "bundle_name_norm": bundle_norm,
        "chunk_hash": chunk_hash,
        "indexed_endpoints": len(endpoints or []),
    }


def correlate_bundle_with_sourcemaps(
    url_or_domain: str,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Given a production JS bundle URL or domain, look up matching indexed
    source maps (e.g. from staging/dev/qa hosts sharing the same root domain
    or normalized bundle stem).
    """
    from ai.memory_store import MemoryStore

    raw = str(url_or_domain or "").strip()
    if not raw:
        return {"status": "error", "matches": [], "correlated_sourcemap_endpoints": []}

    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    root_dom = extract_root_domain(parsed.hostname or raw)
    has_js_path = parsed.path.lower().endswith((".js", ".mjs"))
    bundle_norm = normalize_bundle_name(parsed.path) if has_js_path else None

    store = MemoryStore(db_path=db_path)
    matches = store.find_sourcemap_matches(root_domain=root_dom, bundle_name_norm=bundle_norm, limit=10)
    if not matches and bundle_norm:
        # Broaden search to any bundle on same root domain if exact bundle name differs slightly
        matches = store.find_sourcemap_matches(root_domain=root_dom, bundle_name_norm=None, limit=10)

    endpoints = sorted({ep for m in matches for ep in (m.get("endpoints") or [])})
    return {
        "status": "ok" if matches else "no_match",
        "root_domain": root_dom,
        "bundle_name_norm": bundle_norm or "",
        "matches": matches,
        "correlated_sourcemap_endpoints": endpoints[:80],
    }


_CHUNK_PATH_RE = re.compile(
    r"""['"`]((?:\.?/)?(?:_next/static/(?:chunks|[^'"`\s]+)|assets/[^'"`\s]+|static/js/[^'"`\s]+|chunks/[^'"`\s]+|[a-zA-Z0-9_.-]*chunk[a-zA-Z0-9_.-]*)\.(?:js|mjs)(?:\?[^'"`\s]*)?)['"`]""",
    re.I,
)
_TMPL_API_RE = re.compile(
    r"""`([^`\r\n]{0,80}(?:/(?:api|v\d+|graphql|auth|admin|internal|rest)/[^`\r\n]{1,160}))`""",
    re.I,
)
_CALLSITE_AXIOS_RE = re.compile(
    r"""\baxios\s*\.\s*(get|post|put|patch|delete)\s*\(\s*(['"`])([^'"`\r\n]{1,200})\2""",
    re.I,
)
_CALLSITE_FETCH_RE = re.compile(
    r"""\bfetch\s*\(\s*(['"`])([^'"`\r\n]{1,200})\1(?:\s*,\s*\{([^}]{0,220})\})?""",
    re.I,
)
_CALLSITE_XHR_RE = re.compile(
    r"""\.open\s*\(\s*(['"])(GET|POST|PUT|PATCH|DELETE)\1\s*,\s*(['"`])([^'"`\r\n]{1,200})\3""",
    re.I,
)
_METHOD_OPT_RE = re.compile(r"""method\s*:\s*['"](GET|POST|PUT|PATCH|DELETE)['"]""", re.I)
_INTERP_VAR_RE = re.compile(r"\$\{([^}]+)\}")
_FAMILY_URL_RE = re.compile(r"""['"`](https?://[a-z0-9.-]+(?::\d+)?/(?:api|v\d+|graphql|auth|admin|internal)[^'"`\s]{0,160})['"`]""", re.I)


def discover_bundle_chunks(text: str, base_url: str = "", max_chunks: int = 15) -> List[str]:
    """Discover Vite/Next.js/Webpack chunk URLs referenced inside HTML or entry JS bundles."""
    if not text:
        return []
    base_root = extract_root_domain(urlparse(base_url).hostname or "") if base_url else ""
    found: List[str] = []
    seen: set[str] = set()
    for m in _CHUNK_PATH_RE.finditer(text[:800000]):
        raw_p = m.group(1).strip()
        if not raw_p:
            continue
        full = urljoin(base_url, raw_p) if base_url else raw_p
        if base_url:
            h = (urlparse(full).hostname or "").lower()
            if base_root and h and extract_root_domain(h) != base_root:
                continue
        if full not in seen:
            seen.add(full)
            found.append(full)
            if len(found) >= max_chunks:
                break
    return found


def _normalize_template_path(raw_path: str) -> Tuple[str, List[str]]:
    vars_found: List[str] = []

    def _repl(m: re.Match) -> str:
        expr = m.group(1).strip()
        tail = expr.split(".")[-1]
        clean = re.sub(r"[^a-zA-Z0-9_]", "", tail) or "var"
        if not any(b in clean.lower() for b in ("base", "host", "url", "origin", "prefix", "api")):
            vars_found.append(clean)
        return f"{{{clean}}}"

    norm = _INTERP_VAR_RE.sub(_repl, raw_path)
    idx = norm.find("/")
    if norm.startswith("{") and idx != -1:
        norm = norm[idx:]
    return norm, vars_found


def extract_js_api_surface(text: str, base_url: str = "", target_root: str = "") -> Dict[str, Any]:
    """
    ExecEndpoints-style deep JS call-site, template-literal, parameter, and chunk extractor.
    Keeps registrable-domain family calls while filtering third-party noise.
    """
    if not text:
        return {"endpoints": [], "call_sites": [], "id_params": [], "chunk_urls": []}

    root = (target_root or (extract_root_domain(urlparse(base_url).hostname or "") if base_url else "")).lower()
    src_chunk = normalize_bundle_name(base_url) if base_url else ""
    call_sites: List[Dict[str, Any]] = []
    seen_cs: set[Tuple[str, str]] = set()
    seen_paths: set[str] = set()
    endpoints: set[str] = set()
    id_params: set[str] = set()

    def _add_call(method: str, raw_target: str, is_fallback: bool = False) -> None:
        m_up = (method or "GET").upper()
        norm_p, tvars = _normalize_template_path(raw_target.strip())
        for v in tvars:
            if any(k in v.lower() for k in ("id", "user", "org", "tenant", "account", "order", "uuid", "slug")):
                id_params.add(v)
        path_only = norm_p.split("?", 1)[0]
        if "?" in norm_p:
            for pair in norm_p.split("?", 1)[1].split("&"):
                k = pair.split("=", 1)[0].strip()
                if k and len(k) <= 40:
                    id_params.add(k)
        if not (path_only.startswith("/") or path_only.startswith("http")):
            return
        if path_only.startswith("http"):
            h = (urlparse(path_only).hostname or "").lower()
            if root and h and extract_root_domain(h) != root:
                return
        endpoints.add(path_only[:200])
        if is_fallback and path_only[:180] in seen_paths:
            return
        key = (m_up, path_only[:180])
        if key not in seen_cs and len(call_sites) < 60:
            seen_cs.add(key)
            seen_paths.add(path_only[:180])
            call_sites.append({
                "method": m_up,
                "path": path_only[:180],
                "params": sorted(set(tvars))[:8],
                "source_chunk": src_chunk,
            })

    snippet = text[:800000]
    for m in _CALLSITE_AXIOS_RE.finditer(snippet):
        _add_call(m.group(1), m.group(3))
    for m in _CALLSITE_FETCH_RE.finditer(snippet):
        opts = m.group(3) or ""
        mm = _METHOD_OPT_RE.search(opts)
        _add_call(mm.group(1) if mm else "GET", m.group(2))
    for m in _CALLSITE_XHR_RE.finditer(snippet):
        _add_call(m.group(2), m.group(4))
    for m in _TMPL_API_RE.finditer(snippet):
        _add_call("GET", m.group(1), is_fallback=True)
    if root:
        for m in _FAMILY_URL_RE.finditer(snippet):
            _add_call("GET", m.group(1), is_fallback=True)

    chunk_urls = discover_bundle_chunks(snippet, base_url=base_url)
    return {
        "endpoints": sorted(endpoints)[:60],
        "call_sites": call_sites,
        "id_params": sorted(id_params)[:25],
        "chunk_urls": chunk_urls,
    }
