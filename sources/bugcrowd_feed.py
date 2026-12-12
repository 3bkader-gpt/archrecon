#!/usr/bin/env python3
"""
Bugcrowd Public Scope Feed Client.

Fetches configurable public Bugcrowd engagement JSON (defaulting to
arkadiyt/bounty-targets-data), caches normalized records in
data/bugcrowd_programs.json with 0600 permissions, and degrades cleanly offline.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import CONFIG, DATA, atomic_json_dump, now_iso  # noqa: E402
from pipeline.parse_targets import extract_host  # noqa: E402

DEFAULT_FEED_URL = (
    "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json"
)
OUT = DATA / "bugcrowd_programs.json"
STAMP = DATA / "bugcrowd_programs.synced_at"
DEFAULT_MAX_AGE_HOURS = 24.0


def _slug_from_url_or_name(url: str, name: str) -> str:
    if url:
        seg = url.rstrip("/").rsplit("/", 1)[-1].strip().lower()
        if seg:
            return re.sub(r"[^a-z0-9_-]+", "-", seg).strip("-")
    return re.sub(r"[^a-z0-9]+", "-", (name or "bugcrowd-program").lower()).strip("-")


def _map_bugcrowd_type(raw_type: Any, target: str) -> str:
    val = str(raw_type or "").strip().lower()
    if target.startswith("*.") or "wildcard" in val:
        return "WILDCARD"
    if val in ("api",):
        return "API"
    if val in ("android", "google_play"):
        return "GOOGLE_PLAY_APP_ID"
    if val in ("ios", "apple"):
        return "APPLE_STORE_APP_ID"
    if val in ("website", "domain", "other", ""):
        return "URL" if extract_host(target) else "OTHER"
    return "URL" if extract_host(target) else "OTHER"


def normalize_bugcrowd_program(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a Bugcrowd feed entry into cross-platform ArchRecon schema."""
    name = str(raw.get("name") or "").strip()
    url = str(raw.get("url") or "").strip()
    handle = str(raw.get("handle") or raw.get("code") or _slug_from_url_or_name(url, name)).strip().lower()
    max_payout = int(float(raw.get("max_payout") or raw.get("max_bounty") or 0))
    offers_bounties = bool(raw.get("allows_bounty_splitting") or max_payout > 0 or str(raw.get("license_key") or "").lower() == "bounty")

    targets = raw.get("targets") or {}
    in_scope_raw = targets.get("in_scope") or raw.get("in_scope") or []
    oos_raw = targets.get("out_of_scope") or raw.get("out_of_scope") or []

    structured_scopes: List[Dict[str, Any]] = []
    out_of_scope: List[str] = []
    root_domains = set()

    for item in in_scope_raw if isinstance(in_scope_raw, list) else []:
        if not isinstance(item, dict):
            continue
        target = str(item.get("target") or item.get("uri") or item.get("endpoint") or "").strip()
        if not target:
            continue
        norm_type = _map_bugcrowd_type(item.get("type"), target)
        structured_scopes.append({
            "asset_identifier": target,
            "asset_type": norm_type,
            "eligible_for_submission": True,
            "eligible_for_bounty": offers_bounties,
        })
        if norm_type in ("WILDCARD", "URL", "API"):
            h = extract_host(target)
            if h:
                root_domains.add(h)

    for item in oos_raw if isinstance(oos_raw, list) else []:
        target = str(item.get("target") or item.get("uri") or item if isinstance(item, str) else "").strip()
        if target:
            out_of_scope.append(target)

    return {
        "handle": handle,
        "name": name or handle,
        "platform": "bugcrowd",
        "url": url,
        "offers_bounties": offers_bounties,
        "min_bounty": 0,
        "max_bounty": max_payout,
        "policy": str(raw.get("policy") or ""),
        "automation_policy": "unknown",
        "rate_limit_rps": None,
        "structured_scopes": structured_scopes,
        "out_of_scope": sorted(set(out_of_scope)),
        "root_domains": sorted(root_domains),
        "synced_at": now_iso(),
    }


def sync_programs(
    force: bool = False,
    feed_url: str | None = None,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    out_path: Path = OUT,
) -> List[Dict[str, Any]]:
    """Fetch and normalize Bugcrowd scope JSON unless disabled in config or fresh."""
    cp_cfg = CONFIG.get("cross_platform", {})
    if cp_cfg.get("bugcrowd_enabled") is False:
        print("[*] Bugcrowd sync disabled in config.json")
        return []

    if not force and out_path.exists() and STAMP.exists():
        age_hours = (time.time() - STAMP.stat().st_mtime) / 3600.0
        if age_hours < max_age_hours:
            print(f"[*] bugcrowd_programs.json is {age_hours:.1f}h old (< {max_age_hours:.0f}h) — skipping refresh")
            try:
                return json.loads(out_path.read_text(encoding="utf-8"))
            except Exception:
                return []

    url = (
        feed_url
        or os.environ.get("BUGCROWD_FEED_URL")
        or cp_cfg.get("bugcrowd_feed_url")
        or DEFAULT_FEED_URL
    )
    try:
        resp = requests.get(url, timeout=30, headers={"Accept": "application/json", "User-Agent": "ArchRecon/1.0"})
        resp.raise_for_status()
        payload = resp.json()
    except Exception as exc:
        print(f"[!] Bugcrowd feed fetch skipped ({exc.__class__.__name__}: {str(exc)[:140]})")
        if out_path.exists():
            try:
                return json.loads(out_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return []

    items = payload if isinstance(payload, list) else payload.get("programs", [])
    normalized = [normalize_bugcrowd_program(item) for item in items if isinstance(item, dict)]
    normalized.sort(key=lambda r: (not r["offers_bounties"], -r["max_bounty"], r["handle"]))

    atomic_json_dump(out_path, normalized, indent=1)
    try:
        STAMP.write_text(now_iso() + "\n", encoding="utf-8")
    except Exception:
        pass
    print(f"[+] Saved {len(normalized)} Bugcrowd programs -> {out_path}")
    return normalized


def main() -> None:
    ap = argparse.ArgumentParser(description="Bugcrowd public scope feed client")
    ap.add_argument("--refresh", "--force", dest="refresh", action="store_true", help="Force re-fetch feed")
    ap.add_argument("--url", help="Override feed URL")
    args = ap.parse_args()
    sync_programs(force=args.refresh, feed_url=args.url)


if __name__ == "__main__":
    main()
