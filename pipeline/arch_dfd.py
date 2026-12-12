#!/usr/bin/env python3
"""
ArchHunter Runtime Bridge (`pipeline/arch_dfd.py`).

Executes ArchHunter's compiled Go DFD & Trust-Boundary Hypothesis Engine against
ArchRecon's `signals.jsonl`, then compresses pairwise hypothesis explosions into a
deduplicated `dfd_compact.json` index keyed by mechanism and target host/URL.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import OUT, RECON, atomic_json_dump  # noqa: E402

_REPO_ROOT = Path(__file__).resolve().parents[1]


def find_archhunter_root() -> Optional[Path]:
    """Locate the sibling `ArchHunter` workspace if present on disk."""
    env_dir = (os.environ.get("ARCHHUNTER_DIR") or "").strip()
    candidates = []
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.extend([
        _REPO_ROOT.parent / "ArchHunter",
        _REPO_ROOT / "ArchHunter",
    ])
    for cand in candidates:
        if cand.exists() and (cand / "Runtime").is_dir():
            return cand
    return None


def find_runtime_command() -> Optional[Dict[str, Any]]:
    """
    Resolve the ArchHunter Runtime executable (prebuilt binary preferred, `go run`
    inside `../ArchHunter/Runtime` as local dev fallback).
    """
    env_bin = (os.environ.get("ARCHHUNTER_RUNTIME_BIN") or "").strip()
    if env_bin and Path(env_bin).is_file():
        return {"cmd": [env_bin], "cwd": str(_REPO_ROOT)}

    bin_name = "archhunter-runtime.exe" if os.name == "nt" else "archhunter-runtime"
    local_bin = _REPO_ROOT / "bin" / bin_name
    if local_bin.is_file():
        return {"cmd": [str(local_bin)], "cwd": str(_REPO_ROOT)}

    path_bin = shutil.which("archhunter-runtime")
    if path_bin:
        return {"cmd": [path_bin], "cwd": str(_REPO_ROOT)}

    ah_root = find_archhunter_root()
    if ah_root and shutil.which("go"):
        rt_dir = ah_root / "Runtime"
        if (rt_dir / "cmd" / "runtime" / "main.go").is_file():
            return {"cmd": ["go", "run", "./cmd/runtime"], "cwd": str(rt_dir)}
    return None


def _clean_rationale(text: str) -> str:
    return " ".join(str(text or "").split())[:220]


def compress_hypothesis_report(
    report_data: Dict[str, Any],
    max_nodes_per_group: int = 12,
    top_k: int = 25,
) -> Dict[str, Any]:
    """
    Deduplicate ArchHunter hypotheses by `(mechanism, mechanism_label, rationale)`
    so O(N^2) pairwise trust boundaries collapse into concise architectural themes
    while preserving affected hosts/URLs and $O(1)$ per-host lookup.
    """
    summary = dict(report_data.get("summary") or {})
    raw_hyps = report_data.get("hypotheses") or []

    grouped: Dict[tuple, Dict[str, Any]] = {}
    for h in raw_hyps:
        if not isinstance(h, dict):
            continue
        mech = str(h.get("mechanism") or "UNKNOWN_MECHANISM")
        label = str(h.get("mechanism_label") or mech)
        rationale = _clean_rationale(h.get("rationale") or "")
        key = (mech, label, rationale)

        tier = int(h.get("confidence_tier") or 2)
        risk = float(h.get("risk_score") or 0.0)
        conf = float(h.get("confidence_score") or 0.0)
        nodes = [str(n) for n in (h.get("path_node_ids") or []) if str(n).strip()]

        if key not in grouped:
            grouped[key] = {
                "mechanism": mech,
                "label": label,
                "rationale": rationale,
                "confidence_tier": tier,
                "risk_score": round(risk, 3),
                "confidence_score": round(conf, 3),
                "skill_reference": str(h.get("skill_reference") or ""),
                "occurrences": 1,
                "affected_nodes": list(dict.fromkeys(nodes)),
            }
        else:
            g = grouped[key]
            g["occurrences"] += 1
            g["confidence_tier"] = min(g["confidence_tier"], tier)
            g["risk_score"] = max(g["risk_score"], round(risk, 3))
            g["confidence_score"] = max(g["confidence_score"], round(conf, 3))
            if nodes:
                existing = set(g["affected_nodes"])
                for n in nodes:
                    if n not in existing:
                        g["affected_nodes"].append(n)
                        existing.add(n)

    def _sort_key(item: Dict[str, Any]) -> tuple:
        mech = item["mechanism"]
        broad_smuggling = mech == "REQUEST_SMUGGLING" and len(item["affected_nodes"]) > 30
        broad_parser = mech == "PARSER_DIFFERENTIAL" and (
            item["occurrences"] > 20 or len(item["affected_nodes"]) > 20
        )
        if broad_smuggling or broad_parser:
            specificity = 0
        elif mech != "PARSER_DIFFERENTIAL":
            specificity = 2
        else:
            specificity = 1
        return (
            -item["confidence_tier"],
            specificity,
            item["risk_score"] * item["confidence_score"],
            -len(item["affected_nodes"]),
        )

    ranked = sorted(grouped.values(), key=_sort_key, reverse=True)[:top_k]

    by_host: Dict[str, List[Dict[str, Any]]] = {}
    compact_hyps: List[Dict[str, Any]] = []

    for item in ranked:
        all_nodes = item["affected_nodes"]
        compact_item = {
            "mechanism": item["mechanism"],
            "label": item["label"],
            "rationale": item["rationale"],
            "confidence_tier": item["confidence_tier"],
            "risk_score": item["risk_score"],
            "confidence_score": item["confidence_score"],
            "skill_reference": item["skill_reference"],
            "occurrences": item["occurrences"],
            "affected_node_count": len(all_nodes),
            "sample_nodes": all_nodes[:max_nodes_per_group],
        }
        compact_hyps.append(compact_item)

        host_tag = {
            "mechanism": item["mechanism"],
            "label": item["label"],
            "rationale": item["rationale"],
            "confidence_tier": item["confidence_tier"],
            "skill_reference": item["skill_reference"],
            "specificity": "focused" if len(all_nodes) <= 30 else "program-wide",
        }
        for node_ref in all_nodes[:150]:
            parsed = urlparse(node_ref if "://" in node_ref else f"https://{node_ref}")
            hname = (parsed.hostname or node_ref).lower()
            if not hname:
                continue
            bucket = by_host.setdefault(hname, [])
            if len(bucket) < 5 and not any(
                b["mechanism"] == host_tag["mechanism"] and b["rationale"] == host_tag["rationale"]
                for b in bucket
            ):
                bucket.append(host_tag)

    return {
        "session_id": str(report_data.get("session_id") or ""),
        "summary": {
            "total_nodes": int(summary.get("total_nodes") or 0),
            "total_edges": int(summary.get("total_edges") or 0),
            "total_boundaries": int(summary.get("total_boundaries") or 0),
            "raw_hypotheses": int(summary.get("total_hypotheses") or len(raw_hyps)),
            "unique_hypotheses": len(compact_hyps),
        },
        "hypotheses": compact_hyps,
        "by_host": by_host,
    }


def run_archhunter_dfd(
    signals_file: Path,
    output_dir: Path,
    session_id: str,
    timeout: int = 45,
) -> Dict[str, Any]:
    """
    Execute ArchHunter Runtime on `signals_file` and persist `dfd_compact.json`.
    Returns the compact summary dict or `{}` when runtime is unavailable/fails.
    """
    sig_path = Path(signals_file)
    if not sig_path.is_file() or sig_path.stat().st_size == 0:
        return {}

    rt = find_runtime_command()
    if not rt:
        return {}

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = list(rt["cmd"]) + [
        "-input", str(sig_path),
        "-output", str(out_dir),
        "-session", str(session_id or "default"),
        "-format", "json",
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=rt["cwd"],
            capture_output=True,
            text=True,
            timeout=max(5, int(timeout)),
        )
    except Exception:
        return {}

    hyp_file = out_dir / "HypothesisReport.json"
    if proc.returncode != 0 or not hyp_file.is_file():
        return {}

    try:
        raw_report = json.loads(hyp_file.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}

    compact = compress_hypothesis_report(raw_report)
    compact_file = out_dir / "dfd_compact.json"
    try:
        atomic_json_dump(compact_file, compact)
    except Exception:
        pass
    return compact


def load_dfd_summary(program_dir_or_handle: Any) -> Dict[str, Any]:
    """Load cached `dfd/dfd_compact.json` for a program directory or handle."""
    if not program_dir_or_handle:
        return {}
    p = Path(str(program_dir_or_handle))
    if not p.is_dir():
        p = RECON / str(program_dir_or_handle).lstrip("@")
    compact_file = p / "dfd" / "dfd_compact.json"
    if not compact_file.is_file():
        return {}
    try:
        return json.loads(compact_file.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}


def get_host_dfd_insights(dfd_summary: Dict[str, Any], target_url: str) -> List[Dict[str, Any]]:
    """Return compact architectural DFD hypotheses matching `target_url`'s hostname."""
    if not dfd_summary or not target_url:
        return []
    host = (urlparse(target_url).hostname or "").lower()
    if not host:
        return []
    by_host = dfd_summary.get("by_host") or {}
    return list(by_host.get(host) or [])
