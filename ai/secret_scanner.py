"""
ArchRecon SecretSieve Engine Adapter (Phase 7 / Pillar 2.1).

Wraps the zero-dependency SecretSieve detection engine (multi-provider signatures,
entropy analysis, FP filters for EXAMPLE/placeholder/UUID/hash/Stripe public IDs,
and automatic secret redaction) with sliding-window chunking for minified JS bundles
and exposed sourcemaps.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


_SECRETSIEVE_SRC = (
    Path(__file__).resolve().parent.parent
    / "ai_hunting_pack"
    / "repos"
    / "SecretSieve"
    / "src"
)

_STRIPE_PUBLIC_ID_RE = re.compile(r"^(cus|price|prod|sub|evt|ch|in|acct)_[A-Za-z0-9]+$")


def _load_secretsieve():
    """Lazily add vendored SecretSieve src to sys.path and return core symbols."""
    src_str = str(_SECRETSIEVE_SRC)
    if src_str not in sys.path and _SECRETSIEVE_SRC.is_dir():
        sys.path.insert(0, src_str)

    from secretsieve.detectors.engine import scan_file_content
    from secretsieve.detectors import fp_filters
    from secretsieve.models.config import Config
    from secretsieve.models.stats import ScanStats

    return scan_file_content, fp_filters, Config, ScanStats


def _prepare_scan_lines(
    text: str,
    max_bytes: int = 2_000_000,
    max_chunk_chars: int = 3500,
    overlap: int = 180,
) -> List[Tuple[int, str, bool]]:
    """
    Convert arbitrary JS/sourcemap text into bounded scan lines for SecretSieve.
    Large single-line minified JS bundles are chunked along JS statement boundaries
    with overlap so iter_matches(max_per_line=20) and line length caps never miss secrets.
    """
    if not text:
        return []
    if len(text) > max_bytes:
        text = text[:max_bytes]

    prepared: List[Tuple[int, str, bool]] = []
    for raw_lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.rstrip("\r")
        if len(line) <= max_chunk_chars:
            if line:
                prepared.append((raw_lineno, line, False))
            continue

        start = 0
        line_len = len(line)
        step_floor = max(512, max_chunk_chars - overlap)
        while start < line_len:
            end = min(line_len, start + max_chunk_chars)
            if end < line_len:
                # Prefer snapping chunk end to ';' or ',' or whitespace for cleaner context
                snap = max(line.rfind(";", start + step_floor, end), line.rfind(",", start + step_floor, end))
                if snap > start + 256:
                    end = snap + 1
            chunk = line[start:end]
            if chunk:
                prepared.append((raw_lineno, chunk, False))
            if end >= line_len:
                break
            next_start = max(start + 1, end - overlap)
            start = next_start

    return prepared


def scan_text_for_secrets(
    text: str,
    rel_path: str = "bundle.js",
    min_confidence: int = 0,
    max_findings: int = 25,
) -> Dict[str, Any]:
    """
    Run SecretSieve multi-provider secret scanning + FP filters on raw text.

    Note: `generated=False` is passed intentionally for external attack-surface scanning
    because live exposed `.min.js` / `.map` credentials in production remain exploitable
    and must retain full CRITICAL/HIGH severity for alert triage.
    """
    if not text or not isinstance(text, str):
        return {"findings": [], "suppressed_counts": {}, "engine": "secretsieve"}

    scan_file_content, fp_filters, Config, ScanStats = _load_secretsieve()

    # Keep benign URL filename only (avoid test/example path components accidentally demoting real hosts)
    clean_name = Path(rel_path or "bundle.js").name or "bundle.js"
    low_name = clean_name.lower()
    if any(m in low_name for m in ("example", "sample", "test")):
        clean_name = f"live_{hashlib.md5(clean_name.encode('utf-8', 'ignore')).hexdigest()[:8]}.js"

    cfg = Config(min_confidence=min_confidence, max_findings_per_file=max_findings * 2)
    stats = ScanStats()
    scan_lines = _prepare_scan_lines(text)

    raw_findings = scan_file_content(
        clean_name,
        scan_lines,
        cfg,
        stats,
        generated=False,
        lockfile=False,
    )

    deduped: List[Dict[str, Any]] = []
    seen_keys = set()

    for f in raw_findings:
        # Guard public Stripe object IDs / ARNs even across standalone matches
        if _STRIPE_PUBLIC_ID_RE.match(f.redacted) or fp_filters.is_public_identifier(f.redacted):
            continue

        dedup_key = (f.rule_id, f.value_hash, f.context_key or "")
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        sev = f.severity.lower()
        finding_type = f"{f.provider}_{f.category}".lower()
        deduped.append({
            "rule_id": f.rule_id,
            "type": finding_type,
            "provider": f.provider,
            "category": f.category,
            "severity": sev,
            "confidence": int(f.confidence),
            "confidence_band": f.confidence_band,
            "value": f.redacted,
            "redacted": f.redacted,
            "masked": f.redacted,
            "value_hash": f.value_hash,
            "line": int(f.line),
            "reason": f.reason,
            "reason_codes": list(f.reason_codes),
        })
        if len(deduped) >= max_findings:
            break

    return {
        "findings": deduped,
        "suppressed_counts": dict(stats.suppressed),
        "engine": "secretsieve",
    }
