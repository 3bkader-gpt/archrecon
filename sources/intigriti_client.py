#!/usr/bin/env python3
"""
Intigriti External Researcher API Client.

Authenticates with INTIGRITI_TOKEN (or INTIGRITI_USERNAME/INTIGRITI_TOKEN)
against Intigriti's Researcher API, normalizes scope & RoE fields, and persists
data/intigriti_programs.json with 0600 permissions.
Gracefully degrades if credentials are missing or lack token scope.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import DATA, atomic_json_dump, extract_policy_rate_limit, load_env, now_iso  # noqa: E402
from pipeline.parse_targets import classify_automation, extract_host  # noqa: E402

OUT = DATA / "intigriti_programs.json"
STAMP = DATA / "intigriti_programs.synced_at"
BASE_URL = "https://api.intigriti.com/external/researcher/v1"
DEFAULT_MAX_AGE_HOURS = 24.0


def get_credentials() -> tuple[str, str]:
    """Load Intigriti credentials from environment or .env."""
    load_env()
    user = (os.environ.get("INTIGRITI_USERNAME") or "").strip()
    token = (os.environ.get("INTIGRITI_TOKEN") or os.environ.get("INTIGRITI_API_KEY") or "").strip()
    return user, token


def _headers(token: str) -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "ArchRecon/1.0",
    }


def _request_json(url: str, token: str, params: Optional[dict] = None, timeout: int = 30) -> Any:
    """Perform authenticated GET request with basic 429 retry."""
    for attempt in range(3):
        resp = requests.get(url, headers=_headers(token), params=params, timeout=timeout)
        if resp.status_code == 429:
            wait = min(int(resp.headers.get("Retry-After", 10)), 30)
            time.sleep(wait)
            continue
        if resp.status_code in (401, 403):
            raise PermissionError(f"Intigriti API returned HTTP {resp.status_code}")
        resp.raise_for_status()
        return resp.json()
    raise RuntimeError(f"Intigriti API rate limited after retries: {url}")


def _map_intigriti_asset_type(raw_type: Any) -> str:
    """Normalize Intigriti domain/asset type strings into ArchRecon scope categories."""
    val = str(raw_type or "").strip().lower()
    if any(k in val for k in ("wildcard", "wild")):
        return "WILDCARD"
    if any(k in val for k in ("android", "google")):
        return "GOOGLE_PLAY_APP_ID"
    if any(k in val for k in ("ios", "apple")):
        return "APPLE_STORE_APP_ID"
    if "api" in val:
        return "API"
    if "cidr" in val or "ip" in val:
        return "CIDR"
    if any(k in val for k in ("url", "domain", "web")):
        return "URL"
    return "OTHER"


def normalize_intigriti_program(summary: Dict[str, Any], detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Normalize Intigriti summary/detail payloads to cross-platform ArchRecon format."""
    src = {**(summary or {}), **(detail or {})}
    prog_id = str(src.get("id") or src.get("programId") or "")
    handle = str(src.get("handle") or src.get("slug") or src.get("companyHandle") or prog_id).strip().lower()
    name = str(src.get("name") or handle).strip()

    min_b = 0
    max_b = 0
    bounty_info = src.get("maxBounty") or src.get("bounty") or {}
    if isinstance(bounty_info, dict):
        max_b = int(float(bounty_info.get("value") or 0))
    elif isinstance(bounty_info, (int, float)):
        max_b = int(bounty_info)

    min_info = src.get("minBounty")
    if isinstance(min_info, dict):
        min_b = int(float(min_info.get("value") or 0))
    elif isinstance(min_info, (int, float)):
        min_b = int(min_info)

    rules_parts = []
    for key in ("description", "rulesOfEngagement", "testingRequirements", "outOfScope"):
        val = src.get(key)
        if isinstance(val, str) and val.strip():
            rules_parts.append(val.strip())
        elif isinstance(val, dict):
            rules_parts.append(str(val.get("content") or val.get("description") or ""))
    policy_text = "\n".join(p for p in rules_parts if p)

    structured_scopes: List[Dict[str, Any]] = []
    out_of_scope: List[str] = []
    root_domains = set()

    domains_block = src.get("domains") or src.get("inScope") or []
    if isinstance(domains_block, dict):
        domains_block = domains_block.get("content") or []

    for dom in domains_block if isinstance(domains_block, list) else []:
        if not isinstance(dom, dict):
            continue
        endpoint = str(dom.get("endpoint") or dom.get("value") or dom.get("identifier") or "").strip()
        if not endpoint:
            continue
        type_info = dom.get("type")
        if isinstance(type_info, dict):
            type_raw = type_info.get("value") or type_info.get("id") or ""
        else:
            type_raw = type_info or ""
        norm_type = _map_intigriti_asset_type(type_raw)

        if endpoint.startswith("*.") and norm_type == "URL":
            norm_type = "WILDCARD"

        tier_val = str((dom.get("bountyTable") or {}).get("value") or dom.get("tier") or "").lower()
        is_oos = "out" in tier_val and "scope" in tier_val
        if is_oos:
            out_of_scope.append(endpoint)
            structured_scopes.append({
                "asset_identifier": endpoint,
                "asset_type": norm_type,
                "eligible_for_submission": False,
                "eligible_for_bounty": False,
            })
            continue

        eligible_bounty = max_b > 0 and "no bounty" not in tier_val
        structured_scopes.append({
            "asset_identifier": endpoint,
            "asset_type": norm_type,
            "eligible_for_submission": True,
            "eligible_for_bounty": eligible_bounty,
        })
        if norm_type in ("WILDCARD", "URL", "API"):
            h = extract_host(endpoint)
            if h:
                root_domains.add(h)

    web_links = src.get("webLinks") or {}
    prog_url = web_links.get("detail") if isinstance(web_links, dict) else ""
    if not prog_url:
        prog_url = f"https://app.intigriti.com/researcher/programs/{src.get('companyHandle') or handle}/{handle}"

    return {
        "id": prog_id,
        "handle": handle,
        "name": name,
        "platform": "intigriti",
        "url": prog_url,
        "state": str(src.get("confidentialityLevel", {}).get("value") if isinstance(src.get("confidentialityLevel"), dict) else src.get("status") or "public"),
        "offers_bounties": max_b > 0,
        "min_bounty": min_b,
        "max_bounty": max_b,
        "policy": policy_text,
        "automation_policy": classify_automation(policy_text),
        "rate_limit_rps": extract_policy_rate_limit(policy_text),
        "structured_scopes": structured_scopes,
        "out_of_scope": sorted(set(out_of_scope)),
        "root_domains": sorted(root_domains),
        "synced_at": now_iso(),
    }


def fetch_program_list(token: str, limit: int = 0) -> List[Dict[str, Any]]:
    """Paginate through Intigriti researcher programs list."""
    records: List[Dict[str, Any]] = []
    offset = 0
    page_size = 50
    while True:
        payload = _request_json(f"{BASE_URL}/programs", token, params={"limit": page_size, "offset": offset})
        items = payload.get("records") if isinstance(payload, dict) else payload
        if not isinstance(items, list) or not items:
            break
        records.extend(items)
        if limit and len(records) >= limit:
            return records[:limit]
        max_count = payload.get("maxCount") if isinstance(payload, dict) else None
        offset += len(items)
        if max_count is not None and offset >= int(max_count):
            break
        if len(items) < page_size:
            break
    return records


def sync_programs(
    force: bool = False,
    limit: int = 0,
    workers: int = 4,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    out_path: Path = OUT,
) -> List[Dict[str, Any]]:
    """Fetch and cache Intigriti programs. Returns cached/fetched list or [] on auth failure."""
    if not force and not limit and out_path.exists() and STAMP.exists():
        age_hours = (time.time() - STAMP.stat().st_mtime) / 3600.0
        if age_hours < max_age_hours:
            print(f"[*] intigriti_programs.json is {age_hours:.1f}h old (< {max_age_hours:.0f}h) — skipping refresh")
            try:
                import json
                return json.loads(out_path.read_text(encoding="utf-8"))
            except Exception:
                return []

    _, token = get_credentials()
    if not token:
        print("[!] Intigriti sync skipped: INTIGRITI_TOKEN not configured")
        return []

    try:
        listing = fetch_program_list(token, limit=limit)
    except Exception as exc:
        print(f"[!] Intigriti sync skipped ({exc.__class__.__name__}: {str(exc)[:140]})")
        return []

    def _fetch_detail(item: Dict[str, Any]) -> Dict[str, Any]:
        pid = item.get("id") or item.get("programId")
        detail = None
        if pid:
            try:
                detail = _request_json(f"{BASE_URL}/programs/{pid}", token)
            except Exception:
                detail = None
        return normalize_intigriti_program(item, detail)

    normalized: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futs = [ex.submit(_fetch_detail, item) for item in listing]
        for fut in as_completed(futs):
            try:
                normalized.append(fut.result())
            except Exception:
                pass

    normalized.sort(key=lambda r: (not r["offers_bounties"], r["handle"]))
    atomic_json_dump(out_path, normalized, indent=1)
    try:
        STAMP.write_text(now_iso() + "\n", encoding="utf-8")
    except Exception:
        pass
    print(f"[+] Saved {len(normalized)} Intigriti programs -> {out_path}")
    return normalized


def main() -> None:
    ap = argparse.ArgumentParser(description="Intigriti Researcher API source client")
    ap.add_argument("--refresh", "--force", dest="refresh", action="store_true", help="Force re-fetch from API")
    ap.add_argument("--limit", type=int, default=0, help="Fetch at most N programs")
    ap.add_argument("--workers", type=int, default=4, help="Concurrent detail fetch workers")
    args = ap.parse_args()
    sync_programs(force=args.refresh or bool(args.limit), limit=args.limit, workers=args.workers)


if __name__ == "__main__":
    main()
