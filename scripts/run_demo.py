#!/usr/bin/env python3
"""
Offline demo for ArchRecon.

Runs the real stages (parse -> rank -> diff) on synthetic data in examples/.
It makes no network requests and needs no API keys or recon tools, so a new
user can see the pipeline output in under a minute.

What it does:
  1. Stage 1: parse examples/programs.example.json into run/out/targets.jsonl
  2. Copies examples/signals/<handle>/signals.jsonl into run/recon/ (stand-in
     for a real recon run, which needs subfinder and httpx)
  3. Stage 3: rank the signals into run/out/potential_report.md
  4. Stage 4: diff the signals into run/out/changes.md

Usage:
  python3 scripts/run_demo.py
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
SIGNALS = EXAMPLES / "signals"
RUN = ROOT / "run"
RECON = RUN / "recon"


def stage(title: str) -> None:
    print(f"\n=== {title} " + "=" * max(0, 58 - len(title)))


def run(args: list) -> None:
    print(f"$ python3 {' '.join(args)}")
    result = subprocess.run([sys.executable, *args], cwd=str(ROOT))
    if result.returncode != 0:
        sys.exit(f"[!] step failed (exit {result.returncode}): {' '.join(args)}")


def main() -> None:
    if not SIGNALS.is_dir():
        sys.exit(f"[!] missing demo signals at {SIGNALS}")

    stage("Stage 1 - parse_targets (synthetic programs)")
    run([
        "pipeline/parse_targets.py",
        "--programs", str(EXAMPLES / "programs.example.json"),
        "--no-cross-platform",
    ])

    stage("Loading synthetic recon signals (no network)")
    RECON.mkdir(parents=True, exist_ok=True)
    copied = 0
    for src in sorted(SIGNALS.glob("*/signals.jsonl")):
        dst = RECON / src.parent.name / "signals.jsonl"
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        copied += 1
        print(f"  {src.parent.name}: {sum(1 for _ in dst.open(encoding='utf-8'))} signals")
    if not copied:
        sys.exit("[!] no demo signals found in examples/signals/")

    stage("Stage 3 - rank_targets (heuristics only)")
    run(["pipeline/rank_targets.py", "--no-llm", "--top", "10"])

    stage("Stage 4 - diff_monitor (baseline snapshot)")
    run(["pipeline/diff_monitor.py", "--quiet-first-run"])
    print("  The first run only saves a baseline. No changes exist yet.")

    stage("Stage 4 - diff_monitor (one new host appears)")
    new_host = {
        "url": "https://new-portal.target.example",
        "status_code": 200,
        "content_type": "text/html",
        "server": "nginx",
        "title": "Internal Portal - Preview",
        "tech": ["nginx", "Vue"],
        "content_length": 640,
        "program": "example-bank",
        "root_domain": "target.example",
        "ts": "2026-01-06T02:10:00Z",
    }
    with (RECON / "example-bank" / "signals.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(new_host, ensure_ascii=True) + "\n")
    run(["pipeline/diff_monitor.py"])

    stage("Done")
    for rel in ("run/out/potential_report.md", "run/out/top_targets.txt", "run/out/changes.md"):
        path = ROOT / rel
        print(f"  {'ok ' if path.exists() else '-- '}{rel}")
    print("\nOpen run/out/potential_report.md to see the ranked queue.")
    print("Every row is a lead for manual review, not a confirmed finding.")


if __name__ == "__main__":
    main()
