#!/usr/bin/env bash
# Nightly chain: sync sources -> parse -> recon (top N) -> rank -> deepdive -> diff+alert
# Cron:  0 3 * * * /home/user/archrecon/scripts/run_nightly.sh
export PATH="/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
mkdir -p run/logs run/out run/state

[ -f .env ] && set -a && . ./.env && set +a
export ARCHRECON_BOUNTY_ONLY="${ARCHRECON_BOUNTY_ONLY:-1}"

# don't fight the all-night runner if it's active
if pgrep -f "overnight[.]sh" > /dev/null; then
    echo "[$(date)] overnight.sh active — nightly skipped" >> run/logs/nightly_skip.log
    exit 0
fi

LOG="run/logs/nightly_$(date +%F).log"
echo "===== run @ $(date) =====" >> "$LOG"

python3 -u sources/h1_client.py >> "$LOG" 2>&1       # unified HackerOne API source (Paid + VDP)
python3 -u sources/intigriti_client.py >> "$LOG" 2>&1 || true
python3 -u sources/bugcrowd_feed.py >> "$LOG" 2>&1 || true
python3 -u pipeline/parse_targets.py ${RECON_REFRESH:+--refresh} --notify-scope >> "$LOG" 2>&1
python3 -u sources/hacktivity_client.py --top "${HACKTIVITY_TOP:-15}" >> "$LOG" 2>&1 || true
python3 -u sources/subsidiary_miner.py --top "${SUBSIDIARY_TOP:-15}" >> "$LOG" 2>&1 || true
python3 -u pipeline/recon.py --top "${RECON_TOP_PROGRAMS:-15}" ${RECON_AI_RECURSIVE:+--ai-recursive} >> "$LOG" 2>&1
python3 -u pipeline/rank_targets.py ${RECON_NO_LLM:+--no-llm} >> "$LOG" 2>&1
python3 -u deepdive/deepdive.py >> "$LOG" 2>&1 || echo "[$(date)] deepdive failed (continuing)" >> "$LOG"
python3 -u pipeline/diff_monitor.py --notify >> "$LOG" 2>&1

# keep 30 days of logs
find run/logs -name "*.log" -mtime +30 -delete 2>/dev/null
echo "===== done @ $(date) =====" >> "$LOG"
