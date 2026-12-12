#!/usr/bin/env python3
"""
24-48h Scope & Policy Freshness Watcher (Phase 11.2).

Maintains daily baseline snapshots (`run/state/scope_snapshots.json`) of every
program's structured scope assets, automation_policy, recon_mode, and policy
SHA-256 hash.

On subsequent `parse_targets.py` runs:
  - Detects newly added wildcards/URLs/mobile apps within 0-48h (`fresh_scope_assets`)
  - Detects policy edits (`policy_diff_summary`) & automation relaxations
  - Applies a decaying priority boost (+25 in 0-24h, +12 in 24-48h)
  - Emits high-signal `🆕 [NEW SCOPE]` / `📜 [POLICY SHIFT]` Telegram alerts
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import CONFIG, STATE, atomic_json_dump, now_iso, tg  # noqa: E402

SNAPSHOT_FILE = STATE / "scope_snapshots.json"
FRESH_WINDOW_HOURS = 48.0


def compute_policy_sha256(policy_text: str) -> str:
    """Compute canonical SHA-256 of normalized policy prose."""
    normalized = " ".join((policy_text or "").split()).strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _parse_iso(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return None


def _collect_asset_keys(prog: Dict[str, Any]) -> List[str]:
    keys: Set[str] = set()
    for bucket_name in ("wildcards", "urls", "mobile"):
        for item in prog.get(bucket_name) or []:
            ep = item.get("endpoint") if isinstance(item, dict) else str(item)
            ep_clean = str(ep or "").strip().lower()
            if ep_clean:
                keys.add(ep_clean)
    return sorted(keys)


def _is_policy_relaxed(old_policy: str, old_mode: str, new_policy: str, new_mode: str) -> bool:
    if old_policy == "forbidden" and new_policy != "forbidden":
        return True
    if old_policy == "restricted" and new_policy == "allowed":
        return True
    if old_mode == "passive" and new_mode in ("probe", "full"):
        return True
    return False


def diff_and_update_snapshots(
    parsed_programs: List[Dict[str, Any]],
    snapshot_path: Path = SNAPSHOT_FILE,
    now_dt: Optional[datetime] = None,
    notify: bool = False,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """
    Compare parsed programs against stored daily baseline snapshot, annotate programs
    in-place with fresh-scope metadata & priority boost, persist updated snapshot,
    and optionally emit high-signal alerts.

    Returns (events_list, alert_messages).
    """
    now = now_dt or datetime.now(timezone.utc)
    now_str = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    watcher_cfg = CONFIG.get("scope_watcher", {})
    boost_24h = float(watcher_cfg.get("boost_24h", 25.0))
    boost_48h = float(watcher_cfg.get("boost_48h", 12.0))

    prior_snapshot: Dict[str, Any] = {}
    has_prior_baseline = False
    if snapshot_path.exists():
        try:
            loaded = json.loads(snapshot_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and loaded:
                prior_snapshot = loaded
                has_prior_baseline = True
        except Exception:
            prior_snapshot = {}

    next_snapshot: Dict[str, Any] = {}
    events: List[Dict[str, Any]] = []
    alerts: List[str] = []

    for prog in parsed_programs:
        handle = str(prog.get("handle") or "").strip()
        if not handle:
            continue

        cur_assets = _collect_asset_keys(prog)
        cur_asset_set = set(cur_assets)
        cur_policy = str(prog.get("automation_policy") or "unknown").lower()
        cur_mode = str(prog.get("recon_mode") or "probe").lower()
        cur_sha = str(prog.get("policy_sha256") or "")

        prev = prior_snapshot.get(handle)
        first_seen_map: Dict[str, str] = {}
        added_now: List[str] = []
        policy_diff_summary = ""
        scope_changed_at = prev.get("scope_changed_at") if isinstance(prev, dict) else None
        relaxed = False

        if prev and isinstance(prev, dict):
            prev_assets = set(str(a).lower() for a in (prev.get("assets") or []))
            prev_first_seen = dict(prev.get("asset_first_seen") or {})

            added_now = sorted(cur_asset_set - prev_assets)
            for asset in cur_assets:
                if asset in added_now:
                    first_seen_map[asset] = now_str
                elif asset in prev_first_seen:
                    first_seen_map[asset] = prev_first_seen[asset]
                else:
                    first_seen_map[asset] = prev.get("last_seen_at") or now_str

            if added_now:
                scope_changed_at = now_str

            old_policy = str(prev.get("automation_policy") or "unknown").lower()
            old_mode = str(prev.get("recon_mode") or "probe").lower()
            old_sha = str(prev.get("policy_sha256") or "")

            diff_notes: List[str] = []
            if old_policy != cur_policy or old_mode != cur_mode:
                diff_notes.append(f"automation: {old_policy}/{old_mode} -> {cur_policy}/{cur_mode}")
            if old_sha and cur_sha and old_sha != cur_sha:
                diff_notes.append("policy text updated")
            policy_diff_summary = "; ".join(diff_notes)
            relaxed = _is_policy_relaxed(old_policy, old_mode, cur_policy, cur_mode)

        elif has_prior_baseline:
            # Brand new program added after baseline already existed!
            added_now = list(cur_assets)
            first_seen_map = {a: now_str for a in cur_assets}
            scope_changed_at = now_str
            policy_diff_summary = "new program in feed"
        else:
            # Very first bootstrap baseline: do NOT treat all historical assets as 0-24h fresh
            first_seen_map = {}
            scope_changed_at = None

        # Compute fresh_scope_assets strictly within 0..48h window
        fresh_assets: List[str] = []
        min_age_hours: Optional[float] = None
        for asset in cur_assets:
            ts_str = first_seen_map.get(asset)
            dt = _parse_iso(ts_str) if ts_str else None
            if not dt:
                continue
            age_h = max(0.0, (now - dt).total_seconds() / 3600.0)
            if age_h <= FRESH_WINDOW_HOURS:
                fresh_assets.append(asset)
                if min_age_hours is None or age_h < min_age_hours:
                    min_age_hours = age_h

        boost = 0.0
        if min_age_hours is not None:
            if min_age_hours <= 24.0:
                boost = boost_24h
            elif min_age_hours <= 48.0:
                boost = boost_48h

        if relaxed and boost < boost_48h:
            boost = max(boost, boost_48h)

        # Prune expired timestamps older than 7 days to keep snapshot compact
        compact_first_seen: Dict[str, str] = {}
        for asset, ts_str in first_seen_map.items():
            dt = _parse_iso(ts_str)
            if dt and ((now - dt).total_seconds() / 3600.0) <= 168.0:
                compact_first_seen[asset] = ts_str

        prog["fresh_scope_assets"] = fresh_assets[:30]
        prog["scope_changed_at"] = scope_changed_at
        prog["fresh_scope_age_hours"] = round(min_age_hours, 2) if min_age_hours is not None else None
        prog["scope_watch_boost"] = boost
        if policy_diff_summary:
            prog["policy_diff_summary"] = policy_diff_summary
        if boost > 0:
            prog["priority"] = round(float(prog.get("priority") or 0.0) + boost, 1)

        next_snapshot[handle] = {
            "assets": cur_assets,
            "automation_policy": cur_policy,
            "recon_mode": cur_mode,
            "policy_sha256": cur_sha,
            "scope_changed_at": scope_changed_at,
            "asset_first_seen": compact_first_seen,
            "last_seen_at": now_str,
        }

        if added_now or relaxed or (policy_diff_summary and prev):
            ev = {
                "handle": handle,
                "offers_bounties": bool(prog.get("offers_bounties")),
                "max_bounty": prog.get("max_bounty") or 0,
                "added_assets": added_now,
                "relaxed": relaxed,
                "policy_diff_summary": policy_diff_summary,
                "detected_at": now_str,
            }
            events.append(ev)

            # High-signal alerts only for meaningful paid/unlocked scope shifts
            if added_now and (prog.get("offers_bounties") or len(added_now) <= 20):
                if prog.get("offers_bounties"):
                    sample_list = ", ".join(added_now[:5])
                    extra = f" (+{len(added_now) - 5} more)" if len(added_now) > 5 else ""
                    alerts.append(
                        f"🆕 <b>[NEW SCOPE]</b> @{handle} (max ${prog.get('max_bounty') or 0}): "
                        f"<code>{sample_list}</code>{extra}"
                    )
            if relaxed:
                alerts.append(
                    f"📜 <b>[POLICY SHIFT]</b> @{handle}: {policy_diff_summary}"
                )

    atomic_json_dump(snapshot_path, next_snapshot, indent=1)

    if notify and alerts:
        # Cap burst alerts cleanly so one platform update doesn't flood Telegram
        for msg in alerts[:6]:
            tg(msg)

    return events, alerts
