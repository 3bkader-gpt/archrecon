#!/usr/bin/env python3
"""
Unified HackerOne Hacker API Source Client.

Fetches all open programs accessible to the configured HackerOne researcher account
(Public + Private/soft-launched, both Paid Bug Bounty and VDP programs) along with
their official structured scopes and policy text.

Usage:
  python3 sources/h1_client.py               # refresh if missing or older than 12h
  python3 sources/h1_client.py --refresh     # force full refresh from HackerOne API
  python3 sources/h1_client.py --paid-only   # skip VDP (offers_bounties=false)
  python3 sources/h1_client.py --limit 10    # fetch first N open programs only
"""

import argparse
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import DATA, atomic_json_dump, load_env, now_iso  # noqa: E402

BASE_URL = "https://api.hackerone.com/v1/hackers"
OUT = DATA / "h1_programs.json"
STAMP = DATA / "h1_last_fetch.txt"
DEFAULT_MAX_AGE_HOURS = 12.0

_THREAD_LOCAL = threading.local()


def get_credentials() -> tuple[str, str]:
    """Load HackerOne username and API token from environment or .env."""
    load_env()
    username = (os.environ.get("H1_USERNAME") or os.environ.get("HACKERONE_USERNAME") or "").strip()
    token = (os.environ.get("H1_TOKEN") or os.environ.get("HACKERONE_TOKEN") or "").strip()
    if not username or not token:
        raise RuntimeError(
            "Missing HackerOne credentials: set H1_USERNAME and H1_TOKEN in .env or environment."
        )
    return username, token


def _session(auth: tuple[str, str]) -> requests.Session:
    sess = getattr(_THREAD_LOCAL, "session", None)
    if sess is None or getattr(_THREAD_LOCAL, "auth", None) != auth:
        sess = requests.Session()
        sess.auth = auth
        sess.headers.update({
            "Accept": "application/json",
            "User-Agent": "ArchRecon-H1Client/1.0",
        })
        _THREAD_LOCAL.session = sess
        _THREAD_LOCAL.auth = auth
    return sess


def _request_json(url: str, auth: tuple[str, str], timeout: int = 25, retries: int = 4) -> dict:
    sess = _session(auth)
    last_err = None
    for attempt in range(retries):
        try:
            r = sess.get(url, timeout=timeout)
            if r.status_code == 200:
                return r.json()
            if r.status_code == 401:
                raise RuntimeError("HackerOne API authentication failed (HTTP 401). Check H1_USERNAME / H1_TOKEN.")
            if r.status_code in (429, 500, 502, 503, 504):
                retry_after = r.headers.get("Retry-After")
                delay = float(retry_after) if (retry_after and retry_after.isdigit()) else min(20.0, 1.5 * (2 ** attempt))
                time.sleep(delay)
                last_err = RuntimeError(f"HTTP {r.status_code} on {url}")
                continue
            raise RuntimeError(f"HackerOne API error HTTP {r.status_code} on {url}: {r.text[:200]}")
        except requests.RequestException as e:
            last_err = e
            time.sleep(min(10.0, 1.0 * (2 ** attempt)))
    raise RuntimeError(f"Failed fetching {url}: {last_err}")


def fetch_program_list(
    auth: tuple[str, str],
    include_vdp: bool = True,
    include_paused: bool = False,
    limit: int = 0,
) -> list[dict]:
    """Paginate /v1/hackers/programs and filter by state/bounty preference."""
    programs = []
    url = f"{BASE_URL}/programs?page[number]=1&page[size]=100"
    while url:
        payload = _request_json(url, auth)
        for item in payload.get("data") or []:
            attrs = item.get("attributes") or {}
            if not include_paused and attrs.get("submission_state") != "open":
                continue
            if not include_vdp and not attrs.get("offers_bounties"):
                continue
            programs.append(item)
            if limit and len(programs) >= limit:
                return programs
        url = (payload.get("links") or {}).get("next")
    return programs


def _fetch_all_scopes(handle: str, inline_rel: dict, auth: tuple[str, str]) -> list[dict]:
    """Extract inline scopes and follow explicit pagination links if present."""
    scopes = [s.get("attributes") or {} for s in (inline_rel.get("data") or [])]
    next_url = (inline_rel.get("links") or {}).get("next")
    while next_url and not next_url.endswith("page%5Bnumber%5D=") and not next_url.endswith("page[number]="):
        try:
            payload = _request_json(next_url, auth)
        except RuntimeError as e:
            if "HTTP 400" in str(e):
                break
            raise
        batch = payload.get("data") or []
        if not batch:
            break
        for s in batch:
            scopes.append(s.get("attributes") or {})
        next_url = (payload.get("links") or {}).get("next")
    return scopes


def fetch_program_detail(summary_item: dict, auth: tuple[str, str]) -> dict:
    """Fetch full program policy and structured scopes for a single HackerOne program."""
    attrs = dict(summary_item.get("attributes") or {})
    handle = attrs.get("handle") or ""
    detail = _request_json(f"{BASE_URL}/programs/{handle}", auth)
    d_attrs = detail.get("attributes") or {}
    attrs.update(d_attrs)
    rel_scopes = (detail.get("relationships") or {}).get("structured_scopes") or {}
    scopes = _fetch_all_scopes(handle, rel_scopes, auth)

    return {
        "id": detail.get("id") or summary_item.get("id"),
        "handle": handle,
        "name": attrs.get("name") or handle,
        "url": f"https://hackerone.com/{handle}" if handle else "",
        "state": attrs.get("state") or "public_mode",
        "submission_state": attrs.get("submission_state") or "open",
        "offers_bounties": bool(attrs.get("offers_bounties")),
        "currency": attrs.get("currency") or "usd",
        "gold_standard_safe_harbor": bool(attrs.get("gold_standard_safe_harbor")),
        "fast_payments": bool(attrs.get("fast_payments")),
        "open_scope": bool(attrs.get("open_scope")),
        "policy": attrs.get("policy") or "",
        "structured_scopes": scopes,
        "synced_at": now_iso(),
    }


def sync_programs(
    force: bool = False,
    include_vdp: bool = True,
    include_paused: bool = False,
    limit: int = 0,
    workers: int = 6,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
) -> list[dict]:
    """Fetch HackerOne programs + structured scopes and save to data/h1_programs.json."""
    if not force and not limit and OUT.exists() and STAMP.exists():
        age_hours = (time.time() - STAMP.stat().st_mtime) / 3600.0
        if age_hours < max_age_hours:
            print(f"[*] h1_programs.json is {age_hours:.1f}h old (< {max_age_hours:.0f}h) — skipping refresh")
            return []

    auth = get_credentials()
    print(f"[*] Fetching HackerOne programs for '{auth[0]}' (include_vdp={include_vdp}) ...", flush=True)
    t0 = time.time()
    listing = fetch_program_list(auth, include_vdp=include_vdp, include_paused=include_paused, limit=limit)
    print(f"[*] Found {len(listing)} matching programs; fetching policies & structured scopes ({workers} workers) ...", flush=True)

    results = []
    errors = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(fetch_program_detail, item, auth): (item.get("attributes") or {}).get("handle") for item in listing}
        for fut in as_completed(futs):
            handle = futs[fut]
            try:
                results.append(fut.result())
            except Exception as e:
                errors += 1
                print(f"[!] Failed @{handle}: {e.__class__.__name__}: {str(e)[:120]}")

    results.sort(key=lambda x: (not x.get("offers_bounties"), x.get("state") == "public_mode", x.get("handle", "")))
    atomic_json_dump(OUT, results, indent=1)
    STAMP.write_text(now_iso() + "\n", encoding="utf-8")

    paid_n = sum(1 for r in results if r.get("offers_bounties"))
    vdp_n = len(results) - paid_n
    priv_n = sum(1 for r in results if r.get("state") != "public_mode")
    print(
        f"[+] Saved {len(results)} HackerOne programs ({paid_n} paid, {vdp_n} VDP, {priv_n} private) "
        f"-> {OUT} in {time.time() - t0:.1f}s (errors={errors})"
    )
    return results


def main():
    ap = argparse.ArgumentParser(description="Unified HackerOne API source client")
    ap.add_argument("--refresh", "--force", dest="refresh", action="store_true",
                    help="Force re-fetch from HackerOne API even if cache is fresh")
    ap.add_argument("--paid-only", action="store_true", help="Exclude VDP (offers_bounties=false) programs")
    ap.add_argument("--include-paused", action="store_true", help="Also include paused programs")
    ap.add_argument("--limit", type=int, default=0, help="Fetch only first N programs (smoke testing)")
    ap.add_argument("--workers", type=int, default=6, help="Concurrent detail fetch threads (default 6)")
    args = ap.parse_args()

    try:
        sync_programs(
            force=args.refresh or bool(args.limit),
            include_vdp=not args.paid_only,
            include_paused=args.include_paused,
            limit=args.limit,
            workers=args.workers,
        )
    except Exception as e:
        print(f"[!] H1 sync failed: {e}")
        if not OUT.exists():
            sys.exit(1)


if __name__ == "__main__":
    main()
