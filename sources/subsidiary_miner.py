#!/usr/bin/env python3
"""
M&A / Subsidiary & Acquisition Miner (Phase 11.3).

Passively discovers organization-owned subsidiaries and sibling domains via:
  1. crt.sh TLS Organization clustering (`crt.sh/?O=<OrgName>&output=json`)
  2. Wikidata SPARQL (`wdt:P127` / `wdt:P749` acquisitions + `wdt:P856` domains)
  3. SEC EDGAR submissions / company_tickers.json (opt-in via config.json)

Strict RoE Guardrail:
  Discovered domains are NEVER auto-scanned out of scope. Every candidate is
  verified through `is_host_in_program_scope(domain, prog)`:
    - Covered by existing wildcard / program scope -> recorded in `in_scope_domains`
      (ready for `recon_input/<handle>.txt`).
    - Outside explicit structured scope -> written strictly as read-only intelligence
      in `run/out/ma_candidates.jsonl` (0600) for manual policy verification.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import quote, urlparse

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import (  # noqa: E402
    CONFIG,
    DATA,
    OUT,
    atomic_json_dump,
    extract_root_domain,
    harden_permissions,
    is_host_in_program_scope,
    now_iso,
)

CACHE_FILE = DATA / "subsidiaries_cache.json"
MA_OUT = OUT / "ma_candidates.jsonl"
DEFAULT_CACHE_TTL_DAYS = 7

_THIRD_PARTY_CERT_DOMAINS = {
    "cloudflare.com", "cloudflare.net", "cloudfront.net", "fastly.net",
    "akamai.net", "akamaized.net", "amazonaws.com", "azurewebsites.net",
    "herokuapp.com", "digicert.com", "letsencrypt.org", "sectigo.com",
    "googleapis.com", "github.io", "zendesk.com",
}
_HOST_RE = re.compile(r"^(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}$", re.I)


def _clean_org_name(name: str) -> str:
    cleaned = re.sub(r"\b(inc\.?|corp\.?|llc|ltd\.?|plc|gmbh|b\.v\.|security|bug bounty)\b", "", name or "", flags=re.I)
    return re.sub(r"\s+", " ", cleaned).strip(" ,.-")


def _extract_domain_candidate(raw: str) -> Optional[str]:
    val = (raw or "").strip().lower().rstrip(".")
    if not val:
        return None
    if "://" in val:
        val = urlparse(val).hostname or ""
    if val.startswith("*."):
        val = val[2:]
    if not _HOST_RE.match(val):
        return None
    root = extract_root_domain(val)
    if not root or root in _THIRD_PARTY_CERT_DOMAINS:
        return None
    return val


def query_crtsh_org(org_name: str, timeout: int = 12) -> Set[str]:
    """Query crt.sh by TLS Subject Organization (`O=`) to find org-owned root domains."""
    org = _clean_org_name(org_name)
    if len(org) < 3:
        return set()
    found: Set[str] = set()
    try:
        resp = requests.get(
            f"https://crt.sh/?O={quote(org)}&output=json",
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "ArchRecon/1.0"},
        )
        if resp.status_code != 200 or not resp.text.strip():
            return found
        entries = resp.json()
        if not isinstance(entries, list):
            return found
        for item in entries[:300]:
            if not isinstance(item, dict):
                continue
            for field in ("common_name", "name_value"):
                raw = item.get(field)
                if not raw:
                    continue
                for line in str(raw).splitlines():
                    dom = _extract_domain_candidate(line)
                    if dom:
                        found.add(dom)
    except Exception:
        pass
    return found


def query_wikidata_subsidiaries(org_name: str, timeout: int = 12) -> List[Dict[str, str]]:
    """Query Wikidata SPARQL for companies owned-by / parent-of org_name and their official URLs."""
    org = _clean_org_name(org_name).replace('"', "").replace("\\", "")
    if len(org) < 3:
        return []
    sparql = f"""
    SELECT DISTINCT ?subLabel ?website WHERE {{
      ?parent rdfs:label "{org}"@en .
      {{ ?sub wdt:P127 ?parent . }} UNION {{ ?sub wdt:P749 ?parent . }}
      OPTIONAL {{ ?sub wdt:P856 ?website . }}
      SERVICE wikibase:label {{ bd:serviceParam wikibase:language "en". }}
    }} LIMIT 40
    """
    results: List[Dict[str, str]] = []
    try:
        resp = requests.get(
            "https://query.wikidata.org/sparql",
            params={"format": "json", "query": sparql},
            timeout=timeout,
            headers={"Accept": "application/sparql-results+json", "User-Agent": "ArchRecon/1.0 (security-research)"},
        )
        if resp.status_code != 200:
            return results
        bindings = resp.json().get("results", {}).get("bindings", [])
        for row in bindings:
            sub_name = (row.get("subLabel") or {}).get("value") or ""
            website = (row.get("website") or {}).get("value") or ""
            dom = _extract_domain_candidate(website)
            if sub_name or dom:
                results.append({"name": sub_name, "domain": dom or "", "source": "wikidata"})
    except Exception:
        pass
    return results


def query_sec_edgar(org_name: str, timeout: int = 12) -> List[Dict[str, str]]:
    """Optional SEC EDGAR lookup for US public companies (matches website/ticker metadata)."""
    org = _clean_org_name(org_name).lower()
    if len(org) < 3:
        return []
    ua = os.environ.get("ARCHRECON_SEC_USER_AGENT") or "ArchReconResearch/1.0 research@localhost"
    headers = {"User-Agent": ua, "Accept": "application/json"}
    results: List[Dict[str, str]] = []
    try:
        tickers_resp = requests.get("https://www.sec.gov/files/company_tickers.json", headers=headers, timeout=timeout)
        if tickers_resp.status_code != 200:
            return results
        tickers = tickers_resp.json()
        matched_cik = None
        for entry in (tickers.values() if isinstance(tickers, dict) else []):
            title = str(entry.get("title") or "").lower()
            if org == title or org in title.split():
                matched_cik = str(entry.get("cik_str", "")).zfill(10)
                break
        if not matched_cik:
            return results
        sub_resp = requests.get(f"https://data.sec.gov/submissions/CIK{matched_cik}.json", headers=headers, timeout=timeout)
        if sub_resp.status_code == 200:
            sub_data = sub_resp.json()
            website = _extract_domain_candidate(sub_data.get("website") or "")
            for former in sub_data.get("formerNames") or []:
                fname = former.get("name") or ""
                if fname:
                    results.append({"name": fname, "domain": website or "", "source": "sec_edgar"})
            if website:
                results.append({"name": sub_data.get("name") or org_name, "domain": website, "source": "sec_edgar"})
    except Exception:
        pass
    return results


def _load_cache(cache_path: Path = CACHE_FILE) -> Dict[str, Any]:
    if not cache_path.exists():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _is_fresh(entry: Dict[str, Any], ttl_days: int = DEFAULT_CACHE_TTL_DAYS) -> bool:
    ts = float(entry.get("cached_ts") or 0)
    return (time.time() - ts) < ttl_days * 86400 if ts else False


def mine_program_subsidiaries(
    prog: Dict[str, Any],
    force: bool = False,
    enable_sec: Optional[bool] = None,
    cache_path: Path = CACHE_FILE,
) -> Dict[str, Any]:
    """
    Discover subsidiary candidates for a program and strictly split into:
      - `in_scope_domains`: covered by existing structured scope (safe for recon)
      - `ma_candidates`: out-of-structured-scope intel (read-only only!)
    """
    handle = str(prog.get("handle") or "").strip().lower()
    org_name = str(prog.get("name") or handle).strip()
    existing_roots = {str(d).lower() for d in (prog.get("root_domains") or [])}

    sub_cfg = CONFIG.get("subsidiary_mining", {})
    use_sec = bool(sub_cfg.get("sec_edgar_enabled", False)) if enable_sec is None else enable_sec
    ttl_days = int(sub_cfg.get("cache_ttl_days", DEFAULT_CACHE_TTL_DAYS))

    cache = _load_cache(cache_path)
    cached = cache.get(handle)
    raw_items: List[Dict[str, str]]
    if not force and isinstance(cached, dict) and _is_fresh(cached, ttl_days=ttl_days):
        raw_items = list(cached.get("raw_items") or [])
    else:
        seen_pairs: Dict[tuple[str, str], Dict[str, str]] = {}
        for dom in sorted(query_crtsh_org(org_name)):
            seen_pairs[(dom, "crtsh_org")] = {"name": org_name, "domain": dom, "source": "crtsh_org"}
        for item in query_wikidata_subsidiaries(org_name):
            seen_pairs[(item.get("domain", ""), item.get("name", ""))] = item
        if use_sec:
            for item in query_sec_edgar(org_name):
                seen_pairs[(item.get("domain", ""), item.get("name", ""))] = item
        raw_items = list(seen_pairs.values())
        cache[handle] = {"cached_ts": time.time(), "updated_at": now_iso(), "raw_items": raw_items}
        atomic_json_dump(cache_path, cache, indent=1)

    in_scope_domains: List[str] = []
    ma_candidates: List[Dict[str, Any]] = []

    for item in raw_items:
        dom = _extract_domain_candidate(item.get("domain") or "")
        sub_name = (item.get("name") or "").strip()
        src = item.get("source") or "unknown"
        if dom and dom in existing_roots:
            continue
        if dom:
            allowed, reason = is_host_in_program_scope(dom, prog)
            if allowed and reason == "in_scope":
                if dom not in in_scope_domains:
                    in_scope_domains.append(dom)
                continue
        ma_candidates.append({
            "handle": handle,
            "org_name": org_name,
            "subsidiary_name": sub_name,
            "domain": dom or "",
            "source": src,
            "scope_status": "read_only_manual_review",
            "discovered_at": now_iso(),
        })

    return {
        "handle": handle,
        "in_scope_domains": sorted(set(in_scope_domains)),
        "ma_candidates": ma_candidates,
    }


def get_cached_in_scope_subsidiaries(prog: Dict[str, Any], cache_path: Path = CACHE_FILE) -> List[str]:
    """Zero-network lookup returning cached subsidiary domains verified strictly in-scope."""
    cache = _load_cache(cache_path)
    handle = str(prog.get("handle") or "").strip().lower()
    entry = cache.get(handle)
    if not isinstance(entry, dict):
        return []
    existing_roots = {str(d).lower() for d in (prog.get("root_domains") or [])}
    verified: List[str] = []
    for item in entry.get("raw_items") or []:
        dom = _extract_domain_candidate(item.get("domain") or "")
        if not dom or dom in existing_roots:
            continue
        allowed, reason = is_host_in_program_scope(dom, prog)
        if allowed and reason == "in_scope" and dom not in verified:
            verified.append(dom)
    return sorted(verified)


def main() -> None:
    ap = argparse.ArgumentParser(description="M&A and subsidiary domain miner")
    ap.add_argument("--handle", help="Mine a single program handle from run/out/targets.jsonl")
    ap.add_argument("--top", type=int, default=20, help="Mine top N prioritized programs")
    ap.add_argument("--force", action="store_true", help="Ignore 7-day cache")
    ap.add_argument("--sec", action="store_true", help="Enable SEC EDGAR query")
    args = ap.parse_args()

    targets_file = OUT / "targets.jsonl"
    if not targets_file.exists():
        sys.exit(f"[!] Missing {targets_file} — run pipeline/parse_targets.py first")

    programs = [json.loads(l) for l in targets_file.read_text(encoding="utf-8").splitlines() if l.strip()]
    if args.handle:
        programs = [p for p in programs if str(p.get("handle") or "").lower() == args.handle.lower()]
    else:
        programs = programs[: max(1, args.top)]

    recon_input_dir = OUT / "recon_input"
    recon_input_dir.mkdir(parents=True, exist_ok=True)

    all_ma: List[Dict[str, Any]] = []
    in_scope_total = 0
    for prog in programs:
        res = mine_program_subsidiaries(prog, force=args.force, enable_sec=(True if args.sec else None))
        handle = res["handle"]
        if res["in_scope_domains"]:
            in_scope_total += len(res["in_scope_domains"])
            txt_path = recon_input_dir / f"{handle}.txt"
            existing = set(txt_path.read_text(encoding="utf-8").splitlines()) if txt_path.exists() else set()
            merged = sorted(existing | set(res["in_scope_domains"]))
            txt_path.write_text("\n".join(d for d in merged if d.strip()) + "\n", encoding="utf-8")
        all_ma.extend(res["ma_candidates"])

    if all_ma:
        MA_OUT.parent.mkdir(parents=True, exist_ok=True)
        with open(MA_OUT, "w", encoding="utf-8") as f:
            for item in all_ma:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")
        harden_permissions(MA_OUT)

    print(f"[+] Mined {len(programs)} programs: {in_scope_total} in-scope subsidiary domains added, {len(all_ma)} M&A candidates -> {MA_OUT}")


if __name__ == "__main__":
    main()
