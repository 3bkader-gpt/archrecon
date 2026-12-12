#!/usr/bin/env python3
"""
archrecon Alert Gatekeeper & Telegram Sender.

Filters out noise, dedups alerts across 24h windows, enforces rate limits,
and guarantees that only truly critical bug bounty findings reach Telegram.

Usage:
    python3 notify/tg.py "message"
    python3 notify/tg.py --force "message"
"""
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Dict, Tuple

import requests

ROOT = Path(os.environ.get("ARCHRECON_HOME") or Path(__file__).resolve().parent.parent)
STATE_DIR = ROOT / "run" / "state"
CACHE_FILE = STATE_DIR / "sent_alerts_cache.json"
CONFIG_FILE = ROOT / "config" / "config.json"

# Blocked recon noise patterns in critical_only mode
NOISE_PATTERNS = [
    re.compile(r"🌙\s*(?:<b>)?Overnight recon started", re.IGNORECASE),
    re.compile(r"✅\s*(?:<b>)?Overnight complete", re.IGNORECASE),
    re.compile(r"🗺️\s*(?:<b>)?Source map exposed!", re.IGNORECASE),
    re.compile(r"🔓\s*(?:<b>)?Sensitive param reflects!", re.IGNORECASE),
    re.compile(r"🔎\s*(?:<b>)?ArchRecon Diff", re.IGNORECASE),
    re.compile(r"<b>ArchRecon AGENT — (?:MEDIUM|LOW|INFORMATIONAL)</b>", re.IGNORECASE),
    re.compile(r"verdict:\s*(?:MEDIUM|LOW|INFORMATIONAL)", re.IGNORECASE),
    re.compile(r"Strategy:\s*DISCARD", re.IGNORECASE),
    re.compile(r"Priority Score:\s*[0-6]\.", re.IGNORECASE),
    re.compile(r"Low-value\s+", re.IGNORECASE),
]

# High-priority / exploit whitelist patterns
CRITICAL_WHITELIST_PATTERNS = [
    re.compile(r"\[VERIFIED POC\]", re.IGNORECASE),
    re.compile(r"Closed-Loop Tactical Exploit Confirmed", re.IGNORECASE),
    re.compile(r"ArchRecon AGENT — (?:CRITICAL|HIGH)", re.IGNORECASE),
    re.compile(r"ArchRecon Hot Watch", re.IGNORECASE),
    re.compile(r"Open cloud bucket!", re.IGNORECASE),
    re.compile(r"Secrets in JS", re.IGNORECASE),
    re.compile(r"GraphQL introspection OPEN!", re.IGNORECASE),
    re.compile(r"overnight aborted", re.IGNORECASE),
    re.compile(r"ArchRecon AI Alert: High-Value Target Found", re.IGNORECASE),
    re.compile(r"FATAL", re.IGNORECASE),
    re.compile(r"CRITICAL", re.IGNORECASE),
    re.compile(r"(?:🆕\s*)?(?:<b>)?\[NEW SCOPE\]", re.IGNORECASE),
    re.compile(r"(?:📜\s*)?(?:<b>)?\[POLICY SHIFT\]", re.IGNORECASE),
]


def load_alert_config() -> Dict:
    """Loads alert gatekeeper configuration from config.json."""
    default_cfg = {
        "mode": "critical_only",
        "min_confidence": 0.80,
        "dedup_hours": 24,
        "suppress_recon_noise": True,
        "allow_progress_updates": True,
        "progress_frequency": 15,
        "max_alerts_per_hour": 15,
    }
    if not CONFIG_FILE.exists():
        return default_cfg
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        alerts_cfg = data.get("alerts", {})
        default_cfg.update(alerts_cfg)
        return default_cfg
    except Exception:
        return default_cfg


def normalize_message_signature(text: str) -> str:
    """Strips timestamps, HTML tags, and trailing counters to generate fingerprint."""
    # Strip HTML tags
    clean = re.sub(r"<[^>]+>", " ", text)
    # Strip ISO and human timestamps (e.g. 2026-10-11T18:43:12Z, 2026-10-11)
    clean = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?", "", clean)
    clean = re.sub(r"\d{4}-\d{2}-\d{2}", "", clean)
    # Collapse multiple whitespaces
    clean = re.sub(r"\s+", " ", clean).strip().lower()
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()


def evaluate_alert_gatekeeper(text: str, config: Dict, force: bool = False) -> Tuple[bool, str]:
    """
    Evaluates whether an alert passes the Gatekeeper.
    Returns (should_allow, reason).
    """
    if force or os.environ.get("TG_FORCE") == "1":
        return True, "forced_override"

    mode = os.environ.get("TG_MODE") or config.get("mode", "critical_only")
    if mode == "all":
        return True, "mode_all"

    # 1. Progress updates handling (allowed every 15 programs when allow_progress_updates is True)
    allow_progress = config.get("allow_progress_updates", True)
    is_progress = bool(
        re.search(r"⚙️\s*progress:", text, re.IGNORECASE)
        or re.search(r"programs processed — report refreshed", text, re.IGNORECASE)
    )
    if is_progress:
        if allow_progress:
            return True, "progress_update_allowed"
        return False, "noise_pattern_detected (progress_suppressed)"

    # 2. Noise Pattern Filter
    for pat in NOISE_PATTERNS:
        if pat.search(text):
            return False, f"noise_pattern_detected ({pat.pattern})"

    # 3. Critical Whitelist Filter
    is_whitelisted = any(pat.search(text) for pat in CRITICAL_WHITELIST_PATTERNS)
    if not is_whitelisted and config.get("mode") == "critical_only":
        return False, "not_in_critical_whitelist"

    return True, "critical_finding_verified"


def load_cache() -> Dict:
    """Loads sent alerts cache."""
    if not CACHE_FILE.exists():
        return {}
    try:
        return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_cache(cache: Dict):
    """Saves sent alerts cache atomically."""
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CACHE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(cache, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(CACHE_FILE)
    except Exception:
        pass


def check_dedup_and_rate_limit(sig: str, config: Dict) -> Tuple[bool, str]:
    """
    Checks deduplication cache and hourly rate limit.
    Returns (can_send, reason).
    """
    now = time.time()
    dedup_window = config.get("dedup_hours", 24) * 3600
    max_per_hour = config.get("max_alerts_per_hour", 15)

    cache = load_cache()
    # 1. Deduplication check
    if sig in cache:
        last_sent = cache[sig].get("ts", 0)
        if now - last_sent < dedup_window:
            hours_ago = (now - last_sent) / 3600.0
            return False, f"duplicate_alert_suppressed (sent {hours_ago:.1f}h ago)"

    # 2. Rate limit check (alerts sent in the last 1 hour)
    recent_alerts = [item for item in cache.values() if now - item.get("ts", 0) < 3600]
    if len(recent_alerts) >= max_per_hour:
        return False, f"hourly_rate_limit_exceeded ({len(recent_alerts)}/{max_per_hour} in last hour)"

    return True, "ok"


def record_alert_sent(sig: str, text: str):
    """Records alert signature in cache and cleans up records older than 48 hours."""
    now = time.time()
    cache = load_cache()
    # Purge old entries
    cache = {k: v for k, v in cache.items() if now - v.get("ts", 0) < 172800}
    cache[sig] = {
        "ts": now,
        "preview": text[:100],
    }
    save_cache(cache)


def load_env_vars():
    """Loads .env file into os.environ if token is missing."""
    if os.environ.get("TELEGRAM_BOT_TOKEN") and os.environ.get("TELEGRAM_CHAT_ID"):
        return
    env_file = ROOT / ".env"
    if not env_file.exists():
        return
    try:
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    except Exception:
        pass


def send_telegram_payload(text: str) -> bool:
    """Dispatches raw payload to Telegram Bot API."""
    load_env_vars()
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat = os.environ.get("TELEGRAM_CHAT_ID", "")
    if not token or not chat:
        print("tg: not configured (TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID)")
        return False
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={
                "chat_id": chat,
                "text": text[:3800],
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
            timeout=30,
        )
        print("tg:", r.status_code)
        return r.ok
    except Exception as e:
        err_msg = str(e).replace(token, "<REDACTED>") if token else str(e)
        print(f"tg error: {err_msg}")
        return False


def main():
    args = sys.argv[1:]
    force = False
    if "--force" in args:
        force = True
        args.remove("--force")

    text = " ".join(args).strip() or "(empty)"
    config = load_alert_config()

    # Gatekeeper check
    allowed, reason = evaluate_alert_gatekeeper(text, config, force=force)
    if not allowed:
        print(f"tg: [gatekeeper] alert dropped: {reason}")
        return

    # Deduplication & Rate limit check
    sig = normalize_message_signature(text)
    can_send, limit_reason = check_dedup_and_rate_limit(sig, config)
    if not can_send and not force and os.environ.get("TG_FORCE") != "1":
        print(f"tg: [gatekeeper] {limit_reason}")
        return

    ok = send_telegram_payload(text)
    if ok:
        record_alert_sent(sig, text)


if __name__ == "__main__":
    main()
