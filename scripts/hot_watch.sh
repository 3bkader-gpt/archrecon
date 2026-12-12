#!/usr/bin/env bash
# hot_watch.sh — Fast 3-hour Hot Watch on top 15-20 PAID programs only
# Finishes in minutes without waiting for the 390+ full queue.
#
# Cron example (every 3 hours):
#   0 */3 * * * /home/user/archrecon/scripts/hot_watch.sh
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec "$ROOT/scripts/overnight.sh" --hot-only "$@"
