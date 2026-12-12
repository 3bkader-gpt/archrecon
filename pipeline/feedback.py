#!/usr/bin/env python3
"""
CLI interface for the AI-to-AI Field-Verification Feedback Loop.

Used by an external Technical Field-Verification Model (or operator) to:
  1. Export pending AI findings / top leads (`pending` -> `run/out/field_queue.jsonl` & `.md`).
  2. Submit structured reward/penalty outcomes (`record` / `submit-batch`).
  3. Inspect calibration scorecard (`stats`) or copy the verifier handoff prompt (`prompt`).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ai.feedback_loop import (  # noqa: E402
    OUTCOME_META,
    build_verifier_prompt,
    export_pending_queue,
    submit_field_verdict,
    submit_verdict_batch,
)
from ai.memory_store import MemoryStore, resolve_default_memory_db_path  # noqa: E402


def _parse_batch_payload(raw_text: str) -> List[Dict[str, Any]]:
    txt = (raw_text or "").strip()
    if not txt:
        return []
    if txt.startswith("["):
        data = json.loads(txt)
        if not isinstance(data, list):
            raise ValueError("JSON array expected when input starts with '['")
        return [item for item in data if isinstance(item, dict)]
    if txt.startswith("{"):
        try:
            obj = json.loads(txt)
            if isinstance(obj, dict) and "items" in obj and isinstance(obj["items"], list):
                return [item for item in obj["items"] if isinstance(item, dict)]
            if isinstance(obj, dict):
                return [obj]
        except json.JSONDecodeError:
            pass
    items: List[Dict[str, Any]] = []
    for line in txt.splitlines():
        ls = line.strip()
        if not ls:
            continue
        obj = json.loads(ls)
        if isinstance(obj, dict):
            items.append(obj)
    return items


def cmd_pending(args: argparse.Namespace) -> int:
    res = export_pending_queue(
        program_handle=args.program,
        limit=args.limit,
        min_cognitive_priority=args.min_priority,
        include_top_potential=not args.no_top_potential,
        exclude_blocked=not args.include_blocked,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    print(
        f"[+] Exported {res['count']} pending candidate(s) "
        f"(skipped decided: {res['skipped_decided']}, blocked hidden: {res.get('skipped_blocked', 0)}, "
        f"port-twins collapsed: {res.get('skipped_twins', 0)}, clones collapsed: {res.get('skipped_clones', 0)}, "
        f"non-routable blocked: {res.get('skipped_non_routable', 0)}, out-of-scope skipped: {res.get('skipped_out_of_scope', 0)})"
    )
    print(f"    JSONL -> {res['jsonl_path']}")
    print(f"    Brief -> {res['md_path']}")
    for item in res["items"][:10]:
        print(
            f"    {item['finding_id']}  [{item['source_kind']}/{item['severity']}]  "
            f"@{item['program_handle']}  {item['target_url']}"
        )
    return 0


def cmd_record(args: argparse.Namespace) -> int:
    payload: Dict[str, Any] = {
        "finding_id": args.id or "",
        "outcome": args.outcome,
        "field_evidence": args.evidence or "",
        "failure_reason": args.reason or "",
        "reusable_lesson": args.lesson or "",
        "verifier_model": args.verifier or "external-technical-verifier",
    }
    if args.program:
        payload["program_handle"] = args.program
    if args.url:
        payload["target_url"] = args.url
    if args.vuln_class:
        payload["vuln_class"] = args.vuln_class
    if args.poc:
        payload["poc_curl"] = args.poc

    saved = submit_field_verdict(payload)
    if args.json:
        print(json.dumps(saved, ensure_ascii=False, indent=2))
    else:
        print(
            f"[+] Recorded feedback {saved['finding_id']} -> outcome={saved['outcome']} "
            f"(reward={saved['reward']:+d}, scope_only={saved['scope_only']})"
        )
    return 0


def cmd_submit_batch(args: argparse.Namespace) -> int:
    if args.file == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(args.file).read_text(encoding="utf-8")
    items = _parse_batch_payload(raw)
    res = submit_verdict_batch(items)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"[+] Batch ingested: accepted={res['accepted']} rejected={res['rejected']}")
        for err in res["errors"][:10]:
            print(f"    [!] item {err['index']} ({err['finding_id']}): {err['error']}")
    return 0 if res["rejected"] == 0 else 1


def cmd_stats(args: argparse.Namespace) -> int:
    db_path = resolve_default_memory_db_path()
    if not db_path.is_file():
        empty = {"total_records": 0, "actionable_judged": 0, "wins": 0, "losses": 0, "overall_win_rate": None}
        print(json.dumps(empty, indent=2) if args.json else "[*] No feedback recorded yet.")
        return 0
    card = MemoryStore(db_path=db_path).get_feedback_scorecard()
    if args.json:
        print(json.dumps(card, ensure_ascii=False, indent=2))
        return 0
    wr = f"{card['overall_win_rate']:.1%}" if card.get("overall_win_rate") is not None else "N/A"
    print(f"=== ArchRecon Field Feedback Scorecard ===")
    print(f"Total verdicts: {card['total_records']} | Judged (actionable): {card['actionable_judged']} | Wins: {card['wins']} | Losses: {card['losses']} | Win-rate: {wr}")
    if card.get("by_outcome"):
        print("Outcomes:", ", ".join(f"{k}={v}" for k, v in sorted(card["by_outcome"].items())))
    if card.get("calibrated_tags"):
        print("Active Calibrated Tags (samples >= 3):")
        for tag, meta in sorted(card["calibrated_tags"].items(), key=lambda kv: -abs(kv[1]["delta"]))[:15]:
            print(f"  - {tag:<30} delta={meta['delta']:+d} (n={meta['samples']}, win={meta['win_rate']:.0%})")
    return 0


def cmd_prompt(_args: argparse.Namespace) -> int:
    print(build_verifier_prompt())
    return 0


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ArchRecon AI-to-AI Field Verification Feedback CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_pend = sub.add_parser("pending", help="Export unverified findings into field_queue.jsonl/.md")
    p_pend.add_argument("--program", help="Restrict to a single program handle")
    p_pend.add_argument("--limit", type=int, default=50, help="Max pending items to export")
    p_pend.add_argument("--min-priority", type=float, default=4.0, help="Min cognitive priority score")
    p_pend.add_argument("--no-top-potential", action="store_true", help="Exclude ranked_target fallbacks")
    p_pend.add_argument("--include-blocked", action="store_true", help="Include previously inconclusive_blocked items")
    p_pend.add_argument("--json", action="store_true", help="Print JSON output")
    p_pend.set_defaults(func=cmd_pending)

    p_rec = sub.add_parser("record", help="Submit a single field outcome verdict")
    p_rec.add_argument("--id", help="Deterministic finding_id from field_queue.jsonl")
    p_rec.add_argument("--outcome", required=True, choices=sorted(OUTCOME_META.keys()), help="Verified outcome class")
    p_rec.add_argument("--evidence", default="", help="Concrete observed HTTP/field proof (required for rewards)")
    p_rec.add_argument("--reason", default="", help="Failure/rejection reason (required for penalties)")
    p_rec.add_argument("--lesson", default="", help="Reusable lesson for future AI prompts")
    p_rec.add_argument("--verifier", default="external-technical-verifier", help="Name of technical verifier model")
    p_rec.add_argument("--program", default="", help="Program handle if recording ad-hoc without queued ID")
    p_rec.add_argument("--url", default="", help="Target URL if recording ad-hoc without queued ID")
    p_rec.add_argument("--vuln-class", default="", help="Vulnerability class if recording ad-hoc")
    p_rec.add_argument("--poc", default="", help="Validated curl/PoC command")
    p_rec.add_argument("--json", action="store_true", help="Print JSON output")
    p_rec.set_defaults(func=cmd_record)

    p_batch = sub.add_parser("submit-batch", help="Ingest a JSON/JSONL batch of verdicts from external verifier")
    p_batch.add_argument("--file", required=True, help="Path to JSON array or JSONL verdicts file (or '-' for stdin)")
    p_batch.add_argument("--json", action="store_true", help="Print JSON output")
    p_batch.set_defaults(func=cmd_submit_batch)

    p_stats = sub.add_parser("stats", help="Show precision scorecard & active calibrated weights")
    p_stats.add_argument("--json", action="store_true", help="Print JSON output")
    p_stats.set_defaults(func=cmd_stats)

    p_prompt = sub.add_parser("prompt", help="Print handoff protocol prompt for the external Technical Model")
    p_prompt.set_defaults(func=cmd_prompt)

    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
