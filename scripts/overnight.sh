#!/usr/bin/env bash
# ============================================================================
# overnight.sh — full-night, resumable recon pipeline (slow-link friendly)
#
# Launch (detached — survives closing your PC / dropping ssh):
#   cd ~/archrecon && setsid nohup ./scripts/overnight.sh > run/logs/overnight_console.log 2>&1 < /dev/null &
#
# Hot Watch Mode (top 15-20 PAID programs only, finishes in minutes):
#   ./scripts/overnight.sh --hot-only
#
# Resume: just launch it again — programs marked .done are skipped.
# ============================================================================
export PATH="/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
mkdir -p run/logs run/out run/state

set -a; [ -f ./.env ] && . ./.env; set +a
export ARCHRECON_BOUNTY_ONLY="${ARCHRECON_BOUNTY_ONLY:-1}"

HOT_ONLY=0
for arg in "$@"; do
    case "$arg" in
        --hot-only) HOT_ONLY=1 ;;
    esac
done

if [ "$HOT_ONLY" = "1" ]; then
    LOCK=run/state/hot_watch.lock
    OV_PID="$(cat run/state/overnight.lock 2>/dev/null || true)"
    if [ -n "$OV_PID" ] && kill -0 "$OV_PID" 2>/dev/null; then
        echo "overnight already running (pid $OV_PID); skipping hot_watch"; exit 0
    fi
else
    LOCK=run/state/overnight.lock
fi

LOCK_PID="$(cat "$LOCK" 2>/dev/null || true)"
if [ -n "$LOCK_PID" ] && kill -0 "$LOCK_PID" 2>/dev/null; then
    echo "$(basename "$LOCK" .lock) already running (pid $LOCK_PID)"; exit 0
fi
echo $$ > "$LOCK"
cleanup() {
    pkill -P $$ 2>/dev/null || true
    rm -f "$LOCK"
}
trap cleanup EXIT INT TERM

LOG="run/logs/overnight_$(date +%F).log"
log() { echo "[$(date +%H:%M:%S)] $*" >> "$LOG"; }
tg()  { python3 -u notify/tg.py "$1" >> "$LOG" 2>&1; }

if [ "$HOT_ONLY" = "1" ]; then
    HOT_LOG="run/logs/hot_watch_$(date +%F).log"
    hlog() { echo "[$(date +%H:%M:%S)] $*" >> "$HOT_LOG"; }
    hlog "========== hot-watch start (top ${HOT_WATCH_COUNT:-18} paid) =========="
    if [ "${HOT_REFRESH:-0}" = "1" ] || [ ! -s "run/out/targets.jsonl" ]; then
        timeout "${HOT_PARSE_TIMEOUT:-300}" python3 -u pipeline/parse_targets.py >> "$HOT_LOG" 2>&1 || hlog "parse_targets failed/timed out (using cached targets.jsonl)"
    fi
    timeout "${HOT_RECON_TIMEOUT:-2400}" python3 -u pipeline/recon.py --hot-only --hot-count "${HOT_WATCH_COUNT:-18}" --ai-recursive >> "$HOT_LOG" 2>&1 \
        || hlog "hot-watch recon exited with status $?"
    timeout "${HOT_DIFF_TIMEOUT:-600}" python3 -u pipeline/diff_monitor.py --hot-only --hot-count "${HOT_WATCH_COUNT:-18}" --notify >> "$HOT_LOG" 2>&1 \
        || hlog "hot-watch diff_monitor exited with status $?"
    hlog "========== hot-watch complete =========="
    exit 0
fi

log "========== overnight session start =========="

# 0) be nice to any in-flight recon: wait up to 10 minutes for it (bracket trick avoids
#    matching this script's own cmdline)
WAIT_TRIES=0
while pgrep -f "recon[.]py" > /dev/null && [ "$WAIT_TRIES" -lt 10 ]; do
    WAIT_TRIES=$((WAIT_TRIES + 1))
    log "waiting for in-flight recon process to finish ($WAIT_TRIES/10)..."
    sleep 60
done
# whatever already produced signals.jsonl counts as done
for d in run/recon/*/; do
    [ -s "$d/signals.jsonl" ] && touch "$d/.done"
done

# 1) refresh HackerOne / Intigriti / Bugcrowd sources + parse + build the queue (actionable first, then passive)
timeout "${SYNC_TIMEOUT:-300}" python3 -u sources/intigriti_client.py >> "$LOG" 2>&1 || log "intigriti sync skipped"
timeout "${SYNC_TIMEOUT:-300}" python3 -u sources/bugcrowd_feed.py >> "$LOG" 2>&1 || log "bugcrowd sync skipped"
if [ "${RECON_REFRESH:-1}" = "1" ]; then
    timeout "${PARSE_TIMEOUT:-600}" python3 -u pipeline/parse_targets.py --refresh --notify-scope --queue run/out/overnight_queue.txt >> "$LOG" 2>&1 || log "parse_targets failed/timed out"
else
    timeout "${SYNC_TIMEOUT:-300}" python3 -u sources/h1_client.py >> "$LOG" 2>&1 || log "h1 sync failed (continuing)"
    timeout "${PARSE_TIMEOUT:-600}" python3 -u pipeline/parse_targets.py --notify-scope --queue run/out/overnight_queue.txt >> "$LOG" 2>&1 || log "parse_targets failed/timed out"
fi
timeout "${SYNC_TIMEOUT:-300}" python3 -u sources/hacktivity_client.py --top "${HACKTIVITY_TOP:-15}" >> "$LOG" 2>&1 || log "hacktivity sync skipped"
timeout "${SYNC_TIMEOUT:-300}" python3 -u sources/subsidiary_miner.py --top "${SUBSIDIARY_TOP:-15}" >> "$LOG" 2>&1 || log "subsidiary mining skipped"
QUEUE=$(wc -l < run/out/overnight_queue.txt 2>/dev/null || echo 0)
if [ "$QUEUE" -lt 10 ]; then
    log "queue suspiciously small ($QUEUE) — program data fetch likely truncated. Aborting."
    tg "❌ <b>overnight aborted</b>: queue has only $QUEUE programs — data refresh failed (network?). Fix data and relaunch."
    exit 1
fi
log "🌙 Overnight recon started: queued $QUEUE programs (resume mode)"
log "queue: $QUEUE programs"

# 1b) auto-unlock: programs whose mode turned active but have no live data yet
python3 - << 'PYEOF' >> "$LOG" 2>&1
import json
from pathlib import Path
base = Path.home() / "archrecon"
targets = [json.loads(l) for l in (base / "run/out/targets.jsonl").read_text(encoding="utf-8").split("\n") if l.strip()]
for t in targets:
    if t["recon_mode"] in ("probe", "full") and t["root_domains"]:
        sig = base / "run/recon" / t["handle"] / "signals.jsonl"
        if not sig.exists() or sig.stat().st_size == 0:
            m = base / "run/recon" / t["handle"] / ".done"
            if m.exists():
                m.unlink()
                print(f"[unlock] {t['handle']} — mode={t['recon_mode']}, no live data yet")
PYEOF

# 2) the recon loop — one program at a time, checkpoint after each
i=0
while read -r handle; do
    i=$((i + 1))
    if [ -f "run/recon/$handle/.done" ]; then
        log "[$i/$QUEUE] skip $handle (already done)"
        continue
    fi
    log "[$i/$QUEUE] >>> recon $handle"
    if timeout "${RECON_PROGRAM_TIMEOUT:-5400}" \
        python3 -u pipeline/recon.py --handle "$handle" --ai-recursive >> "$LOG" 2>&1; then
        touch "run/recon/$handle/.done"
        log "[$i/$QUEUE] done $handle"
    else
        log "[$i/$QUEUE] FAILED/TIMEOUT $handle — continuing with next"
    fi
    if [ $((i % 15)) -eq 0 ]; then
        python3 -u pipeline/rank_targets.py >> "$LOG" 2>&1 && log "incremental ranking updated ($i/$QUEUE programs processed)"
        tg "⚙️ progress: <b>$i / $QUEUE</b> programs processed — report refreshed"
    fi
done < run/out/overnight_queue.txt

# 3) final ranking + deep dive + diff (report generated in run/out/changes.md)
timeout "${RANK_TIMEOUT:-300}" python3 -u pipeline/rank_targets.py >> "$LOG" 2>&1 || log "rank_targets failed/timed out"
timeout "${DEEPDIVE_TIMEOUT:-1800}" python3 -u deepdive/deepdive.py >> "$LOG" 2>&1 || log "deepdive failed/timed out (continuing)"
timeout "${DIFF_TIMEOUT:-600}" python3 -u pipeline/diff_monitor.py >> "$LOG" 2>&1 || log "diff_monitor failed/timed out"

DONE_COUNT=$(find run/recon -name ".done" | wc -l)
log "Overnight complete: processed $DONE_COUNT programs total (manual queue: run/out/potential_report.md)"
log "========== overnight session end =========="
