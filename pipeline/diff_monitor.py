#!/usr/bin/env python3
"""
Stage 4 — Continuous Diffing & Hot Watch Alerts.

Compares current recon/<handle>/signals.jsonl snapshots against state/state.json:
  new_host            a subdomain went live
  host_dead           went dark (asset removed / migration)
  status_change       200->403 (new wall) or *->5xx (broken backend)
  title_change        the app on a host changed (new deployment!)
  tech_change         stack swapped
  js_urls_diff        meaningful first-party/app JS bundles newly appeared
  content_hash_change smart normalized HTML hash changed

Supports `--hot-only` to scan & diff only the top 15-20 paid programs safely
without overwriting baseline state of the remaining 370+ programs.
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import quote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import OUT, RECON, STATE, CONFIG, now_iso, atomic_json_dump, load_env  # noqa: E402

STATE_FILE = STATE / "state.json"
MAX_TG = 3500

NOISY_JS_DOMAINS = (
    "googletagmanager.com",
    "google-analytics.com",
    "connect.facebook.net",
    "intercom.io",
    "intercomcdn.com",
    "hotjar.com",
    "segment.com",
    "cdn.segment.com",
    "doubleclick.net",
    "clarity.ms",
    "cloudflareinsights.com",
    "onetrust.com",
    "cookielaw.org",
    "cookiebot.com",
    "datadoghq-browser-agent.com",
    "js-agent.newrelic.com",
)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def filter_meaningful_js_urls(js_urls: list) -> list:
    """Filter third-party analytics/cookie-banner scripts to prevent JS diff noise."""
    cleaned = []
    seen = set()
    for raw in js_urls or []:
        u = str(raw or "").strip()
        if not u:
            continue
        host = (urlparse(u).hostname or "").lower()
        if any(host == d or host.endswith("." + d) for d in NOISY_JS_DOMAINS):
            continue
        if u not in seen:
            seen.add(u)
            cleaned.append(u)
    return sorted(cleaned)


def select_hot_handles(top_n: int = 0) -> list:
    """Select top 15-20 active PAID handles from out/targets.jsonl."""
    if top_n <= 0:
        top_n = int(CONFIG.get("hot_watch", {}).get("top_paid_programs", 18))
    tfile = OUT / "targets.jsonl"
    if not tfile.exists():
        return []
    items = []
    for line in tfile.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        t = json.loads(line)
        if (t.get("offers_bounties") or t.get("paid")) and t.get("recon_mode") in ("full", "probe") and t.get("root_domains"):
            items.append(t)
    items.sort(key=lambda t: (-float(t.get("priority") or 0.0), -int(t.get("max_bounty") or 0)))
    return [t["handle"] for t in items[:top_n] if t.get("handle")]


def load_current(handles: Optional[set] = None):
    current = {}
    recon_dir = RECON
    if not recon_dir.exists():
        return current
    dirs = sorted(recon_dir.iterdir())
    for prog_dir in dirs:
        if not prog_dir.is_dir():
            continue
        if handles is not None and prog_dir.name not in handles:
            continue
        f = prog_dir / "signals.jsonl"
        if not f.exists():
            continue
        for line in f.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            s = json.loads(line)
            if s.get("url"):
                current[s["url"]] = s
    return current


def diff(current, old):
    changes = []
    for url, s in current.items():
        o = old.get(url)
        if not o:
            changes.append({"type": "new_host", "url": url, "program": s.get("program"),
                            "detail": f"status={s.get('status_code')} title={s.get('title')!r}"})
            continue
        if o.get("status_code") != s.get("status_code"):
            changes.append({"type": "status_change", "url": url, "program": s.get("program"),
                            "detail": f"{o.get('status_code')} -> {s.get('status_code')}"})
        if (o.get("title") or "") != (s.get("title") or "") and s.get("title"):
            changes.append({"type": "title_change", "url": url, "program": s.get("program"),
                            "detail": f"{o.get('title')!r} -> {s.get('title')!r}"})
        if sorted(o.get("tech") or []) != sorted(s.get("tech") or []) and s.get("tech"):
            changes.append({"type": "tech_change", "url": url, "program": s.get("program"),
                            "detail": f"{o.get('tech')} -> {s.get('tech')}"})

        # Track meaningful new JS bundle deployments
        if "js_urls" in o:
            old_js = set(filter_meaningful_js_urls(o.get("js_urls") or []))
            new_js = set(filter_meaningful_js_urls(s.get("js_urls") or []))
            added_js = sorted(new_js - old_js)
            if added_js:
                preview = ", ".join(added_js[:3])
                more = f" (+{len(added_js) - 3} more)" if len(added_js) > 3 else ""
                changes.append({
                    "type": "js_urls_diff",
                    "url": url,
                    "program": s.get("program"),
                    "detail": f"{len(added_js)} new JS bundle(s): {preview}{more}",
                    "new_js": added_js,
                })

        # Track smart normalized HTML content hash changes
        old_hash = o.get("content_hash")
        new_hash = s.get("content_hash")
        if old_hash and new_hash and old_hash != new_hash:
            changes.append({
                "type": "content_hash_change",
                "url": url,
                "program": s.get("program"),
                "detail": f"hash {old_hash} -> {new_hash}",
            })

    for url, o in old.items():
        if url not in current:
            changes.append({"type": "host_dead", "url": url, "program": o.get("program"),
                            "detail": "went dark"})
    return changes


def send_telegram(text):
    from notify.tg import (
        load_alert_config,
        evaluate_alert_gatekeeper,
        normalize_message_signature,
        check_dedup_and_rate_limit,
        send_telegram_payload,
        record_alert_sent,
    )
    load_env()
    config = load_alert_config()
    allowed, reason = evaluate_alert_gatekeeper(text, config)
    if not allowed:
        print(f"[*] Telegram diff suppressed by gatekeeper ({reason})")
        return True
    sig = normalize_message_signature(text)
    can_send, limit_reason = check_dedup_and_rate_limit(sig, config)
    if not can_send:
        print(f"[*] Telegram diff suppressed ({limit_reason})")
        return True
    ok = send_telegram_payload(text)
    if ok:
        record_alert_sent(sig, text)
    return ok


def fmt_message(changes, hot_mode: bool = False):
    icons = {
        "new_host": "🆕",
        "host_dead": "💀",
        "status_change": "🔀",
        "title_change": "📦",
        "tech_change": "🧱",
        "js_urls_diff": "📜",
        "content_hash_change": "🧬",
    }
    header = (
        f"⚡ <b>ArchRecon Hot Watch</b> — {len(changes)} fresh live/JS change(s) @ {now_iso()}"
        if hot_mode
        else f"🔎 <b>ArchRecon Diff</b> — {len(changes)} change(s) @ {now_iso()}"
    )
    lines = [header, ""]
    for c in changes:
        extra = f"\n    🤖 {c['ai_summary'][:120]}" if c.get("ai_summary") else ""
        lines.append(
            f"{icons.get(c['type'], '•')} <b>{c['type']}</b> [{c['program']}]\n"
            f"    {c['url'][:100]}\n    {c['detail'][:120]}{extra}"
        )
    return lines


def _run_hot_ai_triage(changes: list, current: dict):
    """Run triage-tier AI only on fresh `new_host` / `js_urls_diff` targets."""
    actionable = [c for c in changes if c.get("type") in ("new_host", "js_urls_diff")]
    if not actionable:
        return
    try:
        from ai.recursive_orchestrator import RecursiveOrchestrator
        by_prog = {}
        for c in actionable:
            prog = c.get("program") or ""
            url = c.get("url")
            if prog and url and url in current:
                by_prog.setdefault(prog, []).append((c, current[url]))
        for prog, items in by_prog.items():
            orch = RecursiveOrchestrator(program_handle=prog, output_dir=RECON / prog)
            try:
                for change, sig in items[:5]:
                    h = orch.process_signal(sig)
                    if h and h.summary:
                        change["ai_summary"] = f"[{h.allocation_strategy.value}:{h.final_priority_score:.1f}] {h.summary}"
            finally:
                orch.drain_tasks()
                orch.shutdown(wait=True)
    except Exception as e:
        print(f"[*] Hot Watch AI triage skipped: {e}")


def main():
    load_env()
    ap = argparse.ArgumentParser(description="Stage 4: diff monitor")
    ap.add_argument("--notify", action="store_true", help="send to Telegram")
    ap.add_argument("--quiet-first-run", action="store_true",
                    help="don't alert the initial 'everything is new' run")
    ap.add_argument("--hot-only", action="store_true",
                    help="diff only top paid programs and alert only on fresh live hosts / new JS bundles")
    ap.add_argument("--hot-count", type=int, default=0,
                    help="number of top paid programs when --hot-only is set")
    ap.add_argument("--handles", help="comma-separated program handles to scope diff/state update")
    ap.add_argument("--ai-triage", action="store_true",
                    help="run triage-tier AI analysis on fresh new_host / js_urls_diff entries")
    args = ap.parse_args()

    target_handles = None
    if args.handles:
        target_handles = {h.strip() for h in args.handles.split(",") if h.strip()}
    elif args.hot_only:
        hot_list = select_hot_handles(top_n=args.hot_count)
        if not hot_list:
            sys.exit("[!] no paid active targets found for --hot-only")
        target_handles = set(hot_list)

    current = load_current(handles=target_handles)
    if not current:
        sys.exit("[!] no signals found — run recon.py first")

    if STATE_FILE.exists():
        old = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    else:
        old = {}

    if target_handles is not None:
        scoped_old = {u: v for u, v in old.items() if v.get("program") in target_handles}
        changes = diff(current, scoped_old)
    else:
        changes = diff(current, old)

    if args.quiet_first_run and not old:
        print(f"[*] First run: baseline saved with {len(current)} hosts (no alerts)")
        changes = []

    if args.ai_triage and changes:
        _run_hot_ai_triage(changes, current)

    OUT.mkdir(exist_ok=True)
    changes_file = OUT / ("hot_changes.jsonl" if args.hot_only else "changes.jsonl")
    md_file = OUT / ("hot_changes.md" if args.hot_only else "changes.md")
    with open(changes_file, "w", encoding="utf-8") as f:
        for c in changes:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")

    if changes:
        md = [f"# {'Hot Watch ' if args.hot_only else ''}Change Report", ""] + [
            f"- **{c['type']}** [{c['program']}] {c['url']} — {c['detail']}"
            for c in changes
        ]
        md_file.write_text("\n".join(md), encoding="utf-8")
        print(f"[+] {len(changes)} change(s) -> {md_file}")

    to_notify = (
        [c for c in changes if c.get("type") in ("new_host", "js_urls_diff")]
        if args.hot_only
        else changes
    )
    if args.notify and to_notify:
        lines = fmt_message(to_notify, hot_mode=args.hot_only)
        chunks, buf = [], ""
        for l in lines:
            if len(buf) + len(l) + 1 > MAX_TG:
                chunks.append(buf)
                buf = l
            else:
                buf = (buf + "\n" + l).strip("\n")
        chunks.append(buf)
        ok = all(send_telegram(c) for c in chunks)
        print(f"[{'+' if ok else '!'}] Telegram: {len(chunks)} message(s) sent")

    if target_handles is not None:
        merged_state = {u: v for u, v in old.items() if v.get("program") not in target_handles}
        merged_state.update(current)
        atomic_json_dump(STATE_FILE, merged_state, indent=1)
        print(f"[*] Scoped state saved: {len(current)} hot hosts merged ({len(merged_state)} total)")
    else:
        atomic_json_dump(STATE_FILE, current, indent=1)
        print(f"[*] State saved: {len(current)} hosts")


if __name__ == "__main__":
    main()
