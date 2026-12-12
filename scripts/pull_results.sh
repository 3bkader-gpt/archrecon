#!/usr/bin/env bash
# pull_results.sh — copy the server's run results (reports, screenshots,
# source maps, api dumps) to the Desktop copy. Run:
#   bash scripts/pull_results.sh
set -uo pipefail
HOST="${ARCHRECON_HOST:-user@your-server.example.com}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$ROOT/run"

echo "[*] pulling results -> $ROOT/run/"
scp -q -r "$HOST:~/archrecon/run/out" "$ROOT/run/" 2>/dev/null
scp -q -r "$HOST:~/archrecon/run/deepdive" "$ROOT/run/" 2>/dev/null
echo "[+] done. Reports: run/out/potential_report.md · run/deepdive/deepdive_report.md"
