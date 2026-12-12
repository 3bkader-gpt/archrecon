#!/usr/bin/env python3
"""
HackerOne Hacktivity Disclosed-Report Intelligence Client (Phase 11.4).

Queries disclosed Hacktivity reports for a program handle (via H1 API when
available or public Hacktivity GraphQL), caches results in
data/hacktivity/<handle>.json (7-day TTL, 0600), and persists aggregated
program triager profiles into MemoryStore (`program_intel` table).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import DATA, OUT, atomic_json_dump, now_iso  # noqa: E402
from sources.h1_client import get_credentials  # noqa: E402

HACKTIVITY_DIR = DATA / "hacktivity"
DEFAULT_TTL_DAYS = 7

_HOT_TOKEN_RE = re.compile(
    r"(/api/v?\d*/[a-z0-9_-]+|/graphql|/oauth[a-z0-9_/-]*|/sso[a-z0-9_/-]*|"
    r"\b(?:sso|oauth|graphql|admin|api|auth|webhook|internal|billing|checkout)\.[a-z0-9.-]+|"
    r"/v[12]/[a-z0-9_-]+)",
    re.I,
)
_NA_HINT_RE = re.compile(
    r"(?:out[- ]of[- ]scope|informative|n/?a|duplicate|missing headers|self[- ]xss|rate limit)",
    re.I,
)


def summarize_hacktivity_reports(handle: str, reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate disclosed Hacktivity items into concise tactical program intel."""
    cwe_counts: Counter = Counter()
    cwe_bounties: Dict[str, List[float]] = {}
    prefix_counts: Counter = Counter()
    rejected_hints: Counter = Counter()
    bounties: List[float] = []

    for rep in reports or []:
        if not isinstance(rep, dict):
            continue
        title = str(rep.get("title") or "")
        weakness = rep.get("weakness") or rep.get("cwe") or ""
        if isinstance(weakness, dict):
            weakness = weakness.get("name") or weakness.get("external_id") or ""
        weakness_str = str(weakness).strip()

        bounty_raw = rep.get("total_awarded_amount") or rep.get("bounty_amount") or 0
        try:
            bounty = float(str(bounty_raw).replace("$", "").replace(",", "") or 0)
        except (ValueError, TypeError):
            bounty = 0.0
        if bounty > 0:
            bounties.append(bounty)

        substate = str(rep.get("substate") or rep.get("state") or "").lower()
        if substate in ("informative", "not-applicable", "spam"):
            if weakness_str:
                rejected_hints[f"{substate}: {weakness_str}"] += 1
            for m in _NA_HINT_RE.findall(title):
                rejected_hints[m.lower()] += 1
        elif weakness_str:
            cwe_counts[weakness_str] += 1
            if bounty > 0:
                cwe_bounties.setdefault(weakness_str, []).append(bounty)

        text_blob = f"{title} {rep.get('url') or ''} {rep.get('severity_rating') or ''}"
        for tok in _HOT_TOKEN_RE.findall(text_blob):
            prefix_counts[tok.lower()] += 1

    accepted_classes = [
        {
            "vuln_class": cls,
            "count": cnt,
            "avg_bounty": round(sum(cwe_bounties.get(cls, [])) / len(cwe_bounties[cls]), 2) if cwe_bounties.get(cls) else 0.0,
        }
        for cls, cnt in cwe_counts.most_common(8)
    ]
    hot_prefixes = [p for p, _ in prefix_counts.most_common(10)]
    rejected_patterns = [r for r, _ in rejected_hints.most_common(6)]

    return {
        "handle": handle.strip().lower(),
        "disclosed_count": len(reports or []),
        "accepted_vuln_classes": accepted_classes,
        "rejected_patterns": rejected_patterns,
        "hot_prefixes": hot_prefixes,
        "avg_bounty": round(sum(bounties) / len(bounties), 2) if bounties else 0.0,
        "max_bounty": round(max(bounties), 2) if bounties else 0.0,
        "updated_at": now_iso(),
    }


def fetch_hacktivity_rest(handle: str, auth: tuple[str, str], max_pages: int = 2) -> List[Dict[str, Any]]:
    """Fetch disclosed Hacktivity via HackerOne API v1 with Basic Auth."""
    items: List[Dict[str, Any]] = []
    for page in range(1, max_pages + 1):
        resp = requests.get(
            "https://api.hackerone.com/v1/hackers/hacktivity",
            auth=auth,
            params={
                "queryString": f"team:{handle} AND disclosed:true",
                "page[number]": page,
                "page[size]": 50,
            },
            headers={"Accept": "application/json", "User-Agent": "ArchRecon/1.0"},
            timeout=20,
        )
        if resp.status_code in (401, 403, 404):
            break
        resp.raise_for_status()
        data = resp.json().get("data") or []
        if not data:
            break
        for node in data:
            attrs = node.get("attributes") or node
            rel = node.get("relationships") or {}
            report_attrs = ((rel.get("report") or {}).get("data") or {}).get("attributes") or {}
            items.append({
                "title": attrs.get("title") or report_attrs.get("title") or "",
                "substate": attrs.get("substate") or report_attrs.get("substate") or "resolved",
                "severity_rating": attrs.get("severity_rating") or "",
                "total_awarded_amount": attrs.get("total_awarded_amount") or 0,
                "cwe": attrs.get("cwe") or "",
                "url": attrs.get("url") or "",
                "disclosed_at": attrs.get("disclosed_at") or "",
            })
        if len(data) < 50:
            break
    return items


def fetch_hacktivity_public_graphql(handle: str, limit: int = 50) -> List[Dict[str, Any]]:
    """Fallback query against HackerOne public GraphQL Hacktivity search."""
    query = """
    query HacktivitySearch($querystring: String!, $count: Int) {
      hacktivity_items(querystring: $querystring, first: $count, secure_order_by: {popular: {direction: DESC}}) {
        nodes {
          ... on Disclosed {
            id
            title: report { title substate weakness { name } }
            severity_rating
            total_awarded_amount
            url
          }
        }
      }
    }
    """
    resp = requests.post(
        "https://hackerone.com/graphql",
        json={"query": query, "variables": {"querystring": f"team:{handle} AND disclosed:true", "count": limit}},
        headers={"Content-Type": "application/json", "User-Agent": "ArchRecon/1.0"},
        timeout=20,
    )
    if resp.status_code != 200:
        return []
    nodes = (((resp.json().get("data") or {}).get("hacktivity_items") or {}).get("nodes") or [])
    items: List[Dict[str, Any]] = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        rep = node.get("title") if isinstance(node.get("title"), dict) else {}
        items.append({
            "title": rep.get("title") or (node.get("title") if isinstance(node.get("title"), str) else ""),
            "substate": rep.get("substate") or "resolved",
            "weakness": (rep.get("weakness") or {}).get("name") or "",
            "severity_rating": node.get("severity_rating") or "",
            "total_awarded_amount": node.get("total_awarded_amount") or 0,
            "url": node.get("url") or "",
        })
    return items


def sync_program_hacktivity(
    handle: str,
    force: bool = False,
    ttl_days: int = DEFAULT_TTL_DAYS,
    cache_dir: Path = HACKTIVITY_DIR,
    memory_db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Fetch, cache, summarize, and store Hacktivity intelligence for a handle."""
    clean_handle = handle.strip().lower()
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_file = cache_dir / f"{clean_handle}.json"

    reports: Optional[List[Dict[str, Any]]] = None
    if not force and cache_file.exists():
        age_days = (time.time() - cache_file.stat().st_mtime) / 86400.0
        if age_days < ttl_days:
            try:
                reports = json.loads(cache_file.read_text(encoding="utf-8"))
            except Exception:
                reports = None

    if reports is None:
        reports = []
        try:
            auth = get_credentials()
            reports = fetch_hacktivity_rest(clean_handle, auth)
        except Exception:
            reports = []
        if not reports:
            try:
                reports = fetch_hacktivity_public_graphql(clean_handle)
            except Exception:
                reports = []
        atomic_json_dump(cache_file, reports, indent=1)

    summary = summarize_hacktivity_reports(clean_handle, reports)

    try:
        from ai.memory_store import MemoryStore
        store = MemoryStore(db_path=memory_db_path)
        store.upsert_program_intel(summary)
    except Exception:
        pass

    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description="HackerOne Hacktivity disclosed-report profiler")
    ap.add_argument("--handle", help="Single program handle to profile")
    ap.add_argument("--top", type=int, default=20, help="Profile top N paid programs from targets.jsonl")
    ap.add_argument("--force", action="store_true", help="Ignore 7-day cache")
    args = ap.parse_args()

    handles: List[str] = []
    if args.handle:
        handles = [args.handle.strip()]
    else:
        targets_file = OUT / "targets.jsonl"
        if not targets_file.exists():
            sys.exit(f"[!] Missing {targets_file}")
        for line in targets_file.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("offers_bounties") and rec.get("handle"):
                handles.append(rec["handle"])
            if len(handles) >= max(1, args.top):
                break

    for h in handles:
        intel = sync_program_hacktivity(h, force=args.force)
        print(
            f"[+] @{h}: disclosed={intel['disclosed_count']} "
            f"avg=${intel['avg_bounty']} top_classes={[c['vuln_class'] for c in intel['accepted_vuln_classes'][:3]]}"
        )


if __name__ == "__main__":
    main()
