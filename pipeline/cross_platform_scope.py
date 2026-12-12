#!/usr/bin/env python3
"""
Cross-Platform Scope & RoE Diffing Engine (Phase 11.1).

Correlates HackerOne programs against Intigriti and Bugcrowd scope feeds by
normalized brand slug and shared registrable root domains. Flags:
  - Shadow scope assets present on Platform B but omitted on Platform A
  - Scope conflicts (in-scope on one platform while out-of-scope on another)
  - RoE / Bounty divergences (e.g., forbidden on H1 vs allowed/higher payout elsewhere)

Outputs `run/out/cross_platform_diffs.jsonl` (0600) and builds fast per-handle
annotations for `pipeline/parse_targets.py`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import DATA, OUT, extract_root_domain, harden_permissions, now_iso  # noqa: E402

DIFFS_OUT = OUT / "cross_platform_diffs.jsonl"

_SUFFIX_RE = re.compile(
    r"[-_.\s]+(?:bug[- ]?bounty[- ]?program|bug[- ]?bounty|bounty|vdp|security|sec|"
    r"inc|corp|corporation|llc|ltd|plc|gmbh|public|private)$",
    re.I,
)


def normalize_brand_slug(name_or_handle: str) -> str:
    """Normalize a program handle or company name to match across platforms."""
    s = (name_or_handle or "").strip().lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    for _ in range(3):
        nxt = _SUFFIX_RE.sub("", s).strip("-")
        if nxt == s:
            break
        s = nxt
    return s.replace("-", "")


def _normalize_asset_key(raw: str) -> str:
    """Normalize a domain/wildcard/URL scope entry for set comparison."""
    s = (raw or "").strip().lower().rstrip("/")
    if not s:
        return ""
    if "://" in s:
        s = urlparse(s).hostname or s
    if s.startswith("*."):
        return "*." + s[2:].split("/")[0].split(":")[0].strip(".")
    return s.split("/")[0].split(":")[0].strip(".")


def _extract_in_and_oos(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Extract normalized in-scope assets, out-of-scope assets, and root domains."""
    in_assets: Set[str] = set()
    oos_assets: Set[str] = set()
    roots: Set[str] = set(str(r).lower() for r in (rec.get("root_domains") or []) if r)

    # Support both raw feeds (structured_scopes) and parsed H1 target dicts (wildcards/urls)
    if "structured_scopes" in rec:
        for sc in rec.get("structured_scopes") or []:
            if not isinstance(sc, dict):
                continue
            ident = _normalize_asset_key(sc.get("asset_identifier") or sc.get("endpoint") or "")
            if not ident:
                continue
            if not sc.get("eligible_for_submission", True):
                oos_assets.add(ident)
                continue
            in_assets.add(ident)
            rd = extract_root_domain(ident.lstrip("*."))
            if rd and "." in rd:
                roots.add(rd)
    else:
        for bucket in (rec.get("wildcards") or []) + (rec.get("urls") or []):
            ep = bucket.get("endpoint") if isinstance(bucket, dict) else str(bucket)
            ident = _normalize_asset_key(ep)
            if ident:
                in_assets.add(ident)
                rd = extract_root_domain(ident.lstrip("*."))
                if rd and "." in rd:
                    roots.add(rd)

    for oos in rec.get("out_of_scope") or []:
        ident = _normalize_asset_key(oos if isinstance(oos, str) else oos.get("endpoint", ""))
        if ident:
            oos_assets.add(ident)

    return {
        "in_assets": in_assets,
        "oos_assets": oos_assets,
        "roots": roots,
    }


def _extract_summary_record(rec: Dict[str, Any], default_platform: str) -> Dict[str, Any]:
    plat = (rec.get("platform") or rec.get("source") or default_platform).strip().lower()
    extracted = _extract_in_and_oos(rec)
    return {
        "platform": plat,
        "handle": str(rec.get("handle") or "").strip(),
        "name": str(rec.get("name") or rec.get("handle") or "").strip(),
        "url": str(rec.get("url") or ""),
        "automation_policy": str(rec.get("automation_policy") or "unknown").lower(),
        "offers_bounties": bool(rec.get("offers_bounties")),
        "max_bounty": int(rec.get("max_bounty") or 0),
        "slugs": {
            normalize_brand_slug(rec.get("handle") or ""),
            normalize_brand_slug(rec.get("name") or ""),
        } - {""},
        **extracted,
    }


def _records_match(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    if a["slugs"] & b["slugs"]:
        return True
    shared_roots = a["roots"] & b["roots"]
    # Require non-empty shared root domain outside massive generic hosting domains
    return bool(shared_roots - {"github.com", "herokuapp.com", "amazonaws.com", "cloudfront.net"})


def compute_cross_platform_diffs(
    h1_records: List[Dict[str, Any]],
    intigriti_records: Optional[List[Dict[str, Any]]] = None,
    bugcrowd_records: Optional[List[Dict[str, Any]]] = None,
    diffs_out: Optional[Path] = DIFFS_OUT,
) -> Dict[str, Dict[str, Any]]:
    """
    Match HackerOne programs with Intigriti & Bugcrowd records and compute shadow scopes
    and RoE divergences. Returns mapping: h1_handle -> enrichment annotation dict.
    """
    h1_norm = [_extract_summary_record(r, "hackerone") for r in (h1_records or []) if r.get("handle")]
    external_norm: List[Dict[str, Any]] = []
    for r in (intigriti_records or []):
        external_norm.append(_extract_summary_record(r, "intigriti"))
    for r in (bugcrowd_records or []):
        external_norm.append(_extract_summary_record(r, "bugcrowd"))

    if not h1_norm or not external_norm:
        return {}

    # Pre-index external entries by root domain and slug for O(N) lookup instead of O(N*M)
    by_root: Dict[str, List[int]] = {}
    by_slug: Dict[str, List[int]] = {}
    for idx, ext in enumerate(external_norm):
        for rd in ext["roots"]:
            by_root.setdefault(rd, []).append(idx)
        for sl in ext["slugs"]:
            by_slug.setdefault(sl, []).append(idx)

    index_by_handle: Dict[str, Dict[str, Any]] = {}
    diff_rows: List[Dict[str, Any]] = []

    for h1 in h1_norm:
        cand_indices: Set[int] = set()
        for rd in h1["roots"]:
            cand_indices.update(by_root.get(rd, ()))
        for sl in h1["slugs"]:
            cand_indices.update(by_slug.get(sl, ()))

        matches = [external_norm[i] for i in sorted(cand_indices) if _records_match(h1, external_norm[i])]
        if not matches:
            continue

        shadow_candidates: List[Dict[str, str]] = []
        scope_conflicts: List[Dict[str, str]] = []
        roe_divergences: List[str] = []
        match_summaries: List[Dict[str, Any]] = []

        for m in matches:
            only_on_ext = sorted(m["in_assets"] - h1["in_assets"] - h1["oos_assets"])
            for asset in only_on_ext:
                shadow_candidates.append({
                    "asset": asset,
                    "source_platform": m["platform"],
                    "source_handle": m["handle"],
                })

            in_ext_but_oos_h1 = sorted(m["in_assets"] & h1["oos_assets"])
            for asset in in_ext_but_oos_h1:
                scope_conflicts.append({
                    "asset": asset,
                    "in_scope_on": m["platform"],
                    "out_of_scope_on": "hackerone",
                })

            in_h1_but_oos_ext = sorted(h1["in_assets"] & m["oos_assets"])
            for asset in in_h1_but_oos_ext:
                scope_conflicts.append({
                    "asset": asset,
                    "in_scope_on": "hackerone",
                    "out_of_scope_on": m["platform"],
                })

            if h1["automation_policy"] == "forbidden" and m["automation_policy"] != "forbidden":
                roe_divergences.append(
                    f"hackerone=forbidden vs {m['platform']}={m['automation_policy']}"
                )
            elif m["max_bounty"] > h1["max_bounty"] and m["max_bounty"] > 0:
                roe_divergences.append(
                    f"higher max_bounty on {m['platform']} (${m['max_bounty']} vs H1 ${h1['max_bounty']})"
                )

            match_summaries.append({
                "platform": m["platform"],
                "handle": m["handle"],
                "url": m["url"],
                "offers_bounties": m["offers_bounties"],
                "max_bounty": m["max_bounty"],
                "automation_policy": m["automation_policy"],
            })

        # Deduplicate shadow candidates preserving order
        seen_shadow: Set[str] = set()
        unique_shadows: List[Dict[str, str]] = []
        for s in shadow_candidates:
            if s["asset"] not in seen_shadow:
                seen_shadow.add(s["asset"])
                unique_shadows.append(s)

        if unique_shadows or scope_conflicts or roe_divergences or match_summaries:
            boost = 0.0
            if unique_shadows:
                boost += min(6.0, len(unique_shadows) * 1.5)
            if roe_divergences:
                boost += 4.0

            entry = {
                "h1_handle": h1["handle"],
                "cross_platform_matches": match_summaries,
                "shadow_scope_candidates": unique_shadows[:40],
                "scope_conflicts": scope_conflicts[:20],
                "roe_divergence": roe_divergences,
                "cross_platform_boost": round(boost, 1),
                "analyzed_at": now_iso(),
            }
            index_by_handle[h1["handle"]] = entry
            if unique_shadows or scope_conflicts or roe_divergences:
                diff_rows.append(entry)

    if diffs_out is not None:
        diffs_out.parent.mkdir(parents=True, exist_ok=True)
        with open(diffs_out, "w", encoding="utf-8") as f:
            for row in diff_rows:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        harden_permissions(diffs_out)

    return index_by_handle


def load_feed_json(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def main() -> None:
    ap = argparse.ArgumentParser(description="Cross-platform scope & RoE diffing (H1 x Intigriti x Bugcrowd)")
    ap.add_argument("--h1", default=str(DATA / "h1_programs.json"))
    ap.add_argument("--intigriti", default=str(DATA / "intigriti_programs.json"))
    ap.add_argument("--bugcrowd", default=str(DATA / "bugcrowd_programs.json"))
    ap.add_argument("--out", default=str(DIFFS_OUT))
    args = ap.parse_args()

    h1 = load_feed_json(Path(args.h1))
    ig = load_feed_json(Path(args.intigriti))
    bc = load_feed_json(Path(args.bugcrowd))

    if not h1:
        sys.exit(f"[!] Missing H1 programs JSON at {args.h1}")

    idx = compute_cross_platform_diffs(h1, ig, bc, diffs_out=Path(args.out))
    shadow_n = sum(len(v["shadow_scope_candidates"]) for v in idx.values())
    conflict_n = sum(len(v["scope_conflicts"]) for v in idx.values())
    print(
        f"[+] Cross-platform correlation: {len(idx)} matched H1 programs, "
        f"{shadow_n} shadow scope asset(s), {conflict_n} conflict(s) -> {args.out}"
    )


if __name__ == "__main__":
    main()
