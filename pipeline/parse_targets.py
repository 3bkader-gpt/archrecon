#!/usr/bin/env python3
"""
Stage 1 — Context-Aware Target Parser (Unified HackerOne API Source).

Reads data/h1_programs.json (produced by sources/h1_client.py) and produces:
  run/out/targets.jsonl                  one line per program with full context
  run/out/recon_input/<handle>.txt       in-scope root domains ready for subfinder
Plus a console summary of priorities and RoE automation policies.

Includes all open HackerOne programs accessible to the researcher account
(Public + Private, Paid Bug Bounty + VDP), filtered strictly to
eligible_for_submission=true structured scope assets.
"""

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import DATA, OUT, SOURCES_DIR, extract_policy_rate_limit, harden_permissions  # noqa: E402

RECON_INPUT = OUT / "recon_input"

# RoE text classifiers. Evaluated clause-by-clause so report-submission bans
# ("do not send unverified reports from automated scanners") are distinguished
# from true scanner-execution bans ("do not run automated scanners").
FORBIDDEN_RE = re.compile(
    r"(?:do\s*not|don'?t|cannot accept|no |never|not\s+use|refrain\s+from|strictly\s+prohibited)[^.]{0,90}"
    r"(?:automatic|automated)[^.]{0,40}(?:scann?er|scanning|tool|testing)"
    r"|use\s+of\s+automated\s+(?:vulnerability\s+)?scanners?\s+is\s+(?:not|prohibited|forbidden)"
    r"|automated\s+(?:scanning|testing)\s+is\s+(?:not|strictly\s+not)\s+(?:allowed|permitted)"
    r"|automated\s+scanners?\s+and\s+tools\s+to\s+find\s+vulnerabilities\s+are\s+strictly\s+not\s+allowed",
    re.I,
)
ALLOWED_RE = re.compile(
    r"automated\s+(?:scanning|tooling|tools)\s+is\s+(?:allowed|permitted)"
    r"|(?:may|can)\s+use\s+automated\s+(?:scanning|tools)"
    r"|automated\s+scanning\s+is\s+permitted",
    re.I,
)
RESTRICTED_RE = re.compile(
    r"(?:denial of service|degradation)[^.]{0,80}(?:automated|scanning)"
    r"|heavy\s+automated"
    r"|(?:rate\s*limit|throttle)[^.]{0,50}(?:automated|scann?ing|scann?ers?)"
    r"|(?:automated|automatic)[^.]{0,60}(?:rate\s*limit|significant\s+traffic|overload|seriously\s+impact|destructive|without\s+prior\s+coordination)"
    r"|(?:significant\s+traffic|overload|seriously\s+impact|destructive|high[- ]volume)[^.]{0,40}(?:automated|scann?ers?|scann?ing)"
    r"|blindly\s+run\s+automated",
    re.I,
)
# Clauses forbidding ONLY raw/unverified automated reports (ArchRecon always
# drafts for human review and never auto-submits raw scanner output).
_REPORT_ONLY_CLAUSE_RE = re.compile(
    r"(?:reports?\s+(?:that\s+are\s+)?(?:simply\s+the\s+)?(?:from|by|using|exported|generated|obtained|based\s+only)"
    r"|(?:send|submit|share|accept(?:ing)?|review|disqualif|unconfirmed|no)\s+[^.\n]{0,45}reports?\s+[^.\n]{0,45}(?:automated|automatic)"
    r"|(?:unverified\s+content\s+generated\s+by\s+automated)"
    r"|do\s+not\s+report\s+using\s+automated"
    r"|do\s+not\s+copy[- ]paste\s+(?:their|scanner)\s+output)",
    re.I,
)
_EXPLICIT_TOOL_BAN_RE = re.compile(
    r"(?:do\s*not|don'?t|never|no)\s+(?:blindly\s+)?(?:run|use|perform|conduct|execute)\s+automated\s+(?:security\s+)?(?:scanners?|scanning|tools?|testing)\b"
    r"|automated\s+scanners?\s*(?:and\s+tools?\s*)?(?:are\s+(?:strictly\s+)?not\s+allowed|is\s+prohibited)",
    re.I,
)

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$",
    re.I,
)
URLISH_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)

MOBILE_TYPES = {
    "APPLE_STORE_APP_ID", "GOOGLE_PLAY_APP_ID", "WINDOWS_APP_STORE_APP_ID",
    "TESTFLIGHT", "OTHER_APK", "OTHER_IPA",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_host(raw: str):
    """Return lowercase hostname from a scope asset identifier, or None."""
    raw = (raw or "").strip()
    if not raw:
        return None
    m = URLISH_RE.match(raw)
    candidate = m.group(0) if m else raw
    candidate = candidate.split("*.", 1)[-1].strip("/")
    host = urlparse(candidate if "//" in candidate else f"https://{candidate}").hostname
    if host and HOSTNAME_RE.match(host) and not host.endswith((".png", ".jpg", ".pdf", ".zip")):
        # Exclude raw IP addresses masquerading as hostnames
        try:
            ipaddress.ip_address(host)
            return None
        except ValueError:
            return host.lower()
    return None


def classify_automation(roe_text: str) -> str:
    """forbidden > restricted > allowed > unknown — clause-aware over policy text."""
    if not roe_text:
        return "unknown"

    clauses = [c.strip() for c in re.split(r"(?<=[.!?])\s+|\r?\n+", roe_text) if c.strip()]
    has_forbidden = False
    has_restricted = False
    has_allowed = False

    for clause in clauses:
        is_report_only = bool(_REPORT_ONLY_CLAUSE_RE.search(clause))
        has_exec_ban = bool(_EXPLICIT_TOOL_BAN_RE.search(clause))
        if is_report_only and not has_exec_ban:
            continue
        if RESTRICTED_RE.search(clause):
            has_restricted = True
            # Rate-limited / non-destructive / overload cautions are restricted, not full ban,
            # unless the clause separately contains a blanket execution ban.
            if not re.search(r"\bno\s+automated\s+scanners?\b", clause, re.I):
                continue
        if FORBIDDEN_RE.search(clause):
            has_forbidden = True
            continue
        if ALLOWED_RE.search(clause):
            has_allowed = True

    if has_forbidden:
        return "forbidden"
    if has_restricted:
        return "restricted"
    if has_allowed:
        return "allowed"
    return "unknown"


def parse_bounty_text(text: str) -> int:
    if not text:
        return 0
    amounts = [int(a.replace(",", "")) for a in re.findall(r"\$([\d,]{2,9})", text)]
    # Cap absurd outliers from example text unless reasonable bounty tier
    reasonable = [a for a in amounts if 50 <= a <= 2_000_000]
    return max(reasonable, default=0)


def parse_h1_program(p: dict) -> dict:
    """Parse a normalized HackerOne program record into the pipeline targets.jsonl schema."""
    handle = (p.get("handle") or "").strip()
    roe_text = p.get("policy") or ""
    offers_bounties = bool(p.get("offers_bounties"))
    state = p.get("state") or "public_mode"

    wildcards, urls, ip_ranges, ai_models, mobile, source_code, other = [], [], [], [], [], [], []
    out_of_scope = []
    root_domains = set()
    bounty_root_domains = set()

    for sc in p.get("structured_scopes") or []:
        etype = (sc.get("asset_type") or "").upper()
        ep = (sc.get("asset_identifier") or "").strip()
        if not ep:
            continue
        if not sc.get("eligible_for_submission", False):
            if etype in ("WILDCARD", "URL", "DOMAIN", "API"):
                out_of_scope.append(ep)
            continue
        is_bounty_asset = bool(sc.get("eligible_for_bounty"))
        tier = "Bounty" if is_bounty_asset else ("VDP" if not offers_bounties else "No Bounty")
        entry = {
            "endpoint": ep,
            "tier": tier,
            "description": sc.get("instruction") or "",
            "skills": [],
            "max_severity": sc.get("max_severity") or "",
            "eligible_for_bounty": is_bounty_asset,
        }
        if etype == "WILDCARD":
            wildcards.append(entry)
            h = extract_host(ep)
            if h:
                root_domains.add(h)
                if is_bounty_asset:
                    bounty_root_domains.add(h)
        elif etype in ("URL", "DOMAIN", "API"):
            urls.append(entry)
            h = extract_host(ep)
            if h:
                root_domains.add(h)
                if is_bounty_asset:
                    bounty_root_domains.add(h)
        elif etype == "CIDR":
            ip_ranges.append(entry)
        elif etype == "AI_MODEL":
            ai_models.append(entry)
        elif etype in MOBILE_TYPES:
            mobile.append({**entry, "platform": etype})
        elif etype == "SOURCE_CODE":
            source_code.append(entry)
        else:
            other.append(entry)

    policy = classify_automation(roe_text)
    rate_limit_rps = extract_policy_rate_limit(roe_text)
    active_fuzz_allowed = (policy == "allowed")

    if policy == "allowed":
        mode = "full"
    elif policy == "forbidden":
        mode = "passive"
    elif os.environ.get("ARCHRECON_STRICT_UNKNOWN_PASSIVE") == "1":
        mode = "passive"
    else:
        mode = "probe"

    roe_note = None
    if policy == "forbidden":
        allowed_handles = [
            h.strip().lower() for h in os.environ.get("FORBIDDEN_POLICY_ALLOWED_HANDLES", "").split(",") if h.strip()
        ]
        exceptions_file = Path(__file__).resolve().parents[1] / "config" / "roe_exceptions.json"
        documented_exceptions = []
        if exceptions_file.exists():
            try:
                documented_exceptions = [h.lower() for h in json.loads(exceptions_file.read_text(encoding="utf-8"))]
            except Exception:
                pass

        if handle.lower() in allowed_handles or handle.lower() in documented_exceptions:
            mode = "probe"
            roe_note = (f"RoE documented exception active for @{handle} — scanner policy overridden to light probe. "
                        "Every finding MUST be manually verified before submission.")
        elif os.environ.get("INCLUDE_FORBIDDEN_POLICY") == "1":
            mode = "probe"
            roe_note = ("RoE global override (INCLUDE_FORBIDDEN_POLICY=1) active — program policy is forbidden. "
                        "Every finding MUST be manually verified before submission.")

    max_b = parse_bounty_text(roe_text) if offers_bounties else 0
    safe_harbour = bool(p.get("gold_standard_safe_harbor"))
    from pipeline.scope_watcher import compute_policy_sha256
    policy_sha256 = compute_policy_sha256(roe_text)
    if offers_bounties:
        priority = round(
            25
            + min(30, max_b / 100)
            + min(30, len(wildcards) * 3)
            + (10 if max_b >= 1000 else 0)
            + (10 if state != "public_mode" else 0)
            + (5 if safe_harbour else 0),
            1,
        )
    else:
        priority = round(
            min(15, len(wildcards) * 2)
            + min(10, len(urls))
            + (5 if safe_harbour else 0),
            1,
        )

    return {
        "handle": handle,
        "name": p.get("name") or handle,
        "url": p.get("url") or f"https://hackerone.com/{handle}",
        "min_bounty": 0,
        "max_bounty": max_b,
        "offers_bounties": offers_bounties,
        "paid": offers_bounties,
        "state": state,
        "wildcards": wildcards,
        "urls": urls,
        "ip_ranges": ip_ranges,
        "ai_models": ai_models,
        "mobile": mobile,
        "source_code": source_code,
        "other_scope": other,
        "out_of_scope": out_of_scope,
        "root_domains": sorted(root_domains),
        "bounty_root_domains": sorted(bounty_root_domains),
        "automation_policy": policy,
        "recon_mode": mode,
        "active_fuzz_allowed": active_fuzz_allowed,
        "rate_limit_rps": rate_limit_rps,
        "intigriti_me": False,
        "required_header": None,
        "required_user_agent": None,
        "identity_issues": [],
        "safe_harbour": safe_harbour,
        "roe_note": roe_note,
        "policy_sha256": policy_sha256,
        "priority": priority,
        "source": "hackerone",
        "parsed_at": now_iso(),
    }


def main():
    ap = argparse.ArgumentParser(description="Stage 1: unified HackerOne target parser")
    ap.add_argument("--programs", default=str(DATA / "h1_programs.json"),
                    help="Path to h1_programs.json")
    ap.add_argument("--refresh", action="store_true",
                    help="Re-run sources/h1_client.py --refresh first")
    ap.add_argument("--paid-only", action="store_true",
                    help="Exclude VDP programs (default: include both Paid and VDP)")
    ap.add_argument("--queue", help="Write overnight recon queue (handles, priority order)")
    ap.add_argument("--no-cross-platform", action="store_true",
                    help="Skip cross-platform scope diffing against Intigriti/Bugcrowd")
    ap.add_argument("--notify-scope", action="store_true",
                    help="Send Telegram alerts on fresh 0-48h scope expansions or policy relaxations")
    args = ap.parse_args()

    src = Path(args.programs)
    if args.refresh:
        client = SOURCES_DIR / "h1_client.py"
        if client.exists():
            print("[*] Refreshing HackerOne programs via sources/h1_client.py --refresh ...")
            cmd = [sys.executable, str(client), "--refresh"]
            if args.paid_only:
                cmd.append("--paid-only")
            subprocess.run(cmd, check=False)
        else:
            print("[!] sources/h1_client.py not found, skipping refresh")

    if not src.exists():
        sys.exit(f"[!] No h1_programs.json found at {src} — run: python3 sources/h1_client.py --refresh")

    with open(src, encoding="utf-8") as f:
        programs = json.load(f)

    bounty_only = bool(args.paid_only or os.environ.get("ARCHRECON_BOUNTY_ONLY") == "1")
    if bounty_only:
        programs = [p for p in programs if p.get("offers_bounties")]

    OUT.mkdir(exist_ok=True)
    RECON_INPUT.mkdir(exist_ok=True)

    # Remove stale recon_input files from retired sources so only active H1 handles remain
    active_handles = {p.get("handle") for p in programs if p.get("handle")}
    for old_txt in RECON_INPUT.glob("*.txt"):
        if old_txt.stem not in active_handles:
            old_txt.unlink(missing_ok=True)

    parsed = [parse_h1_program(p) for p in programs if p.get("handle")]

    # Phase 11.1: Cross-platform scope & RoE diffing (H1 x Intigriti x Bugcrowd)
    if not args.no_cross_platform:
        try:
            from pipeline.cross_platform_scope import compute_cross_platform_diffs, load_feed_json
            ig_records = load_feed_json(DATA / "intigriti_programs.json")
            bc_records = load_feed_json(DATA / "bugcrowd_programs.json")
            if ig_records or bc_records:
                cp_index = compute_cross_platform_diffs(parsed, ig_records, bc_records)
                for t in parsed:
                    ann = cp_index.get(t["handle"])
                    if ann:
                        t["cross_platform_matches"] = ann["cross_platform_matches"]
                        t["shadow_scope_candidates"] = ann["shadow_scope_candidates"]
                        t["scope_conflicts"] = ann["scope_conflicts"]
                        t["roe_divergence"] = ann["roe_divergence"]
                        t["cross_platform_boost"] = ann["cross_platform_boost"]
                        t["priority"] = round(float(t["priority"]) + float(ann["cross_platform_boost"]), 1)
        except Exception as e:
            print(f"[!] Cross-platform scope diffing skipped: {e}")

    # Phase 11.2: 24-48h Scope & Policy Freshness Watcher
    scope_events = []
    try:
        from pipeline.scope_watcher import diff_and_update_snapshots
        scope_events, _ = diff_and_update_snapshots(parsed, notify=args.notify_scope)
    except Exception as e:
        print(f"[!] Scope watcher skipped: {e}")

    # Phase 11.3: Attach any cached in-scope subsidiary domains (strictly RoE-verified)
    try:
        from sources.subsidiary_miner import get_cached_in_scope_subsidiaries
        for t in parsed:
            sub_domains = get_cached_in_scope_subsidiaries(t)
            if sub_domains:
                t["subsidiary_domains"] = sub_domains
                t["root_domains"] = sorted(set(t["root_domains"]) | set(sub_domains))
    except Exception:
        pass

    if bounty_only:
        for t in parsed:
            if "bounty_root_domains" in t:
                t["root_domains"] = list(t["bounty_root_domains"])

    parsed.sort(key=lambda x: -x["priority"])

    with open(OUT / "targets.jsonl", "w", encoding="utf-8") as f:
        for t in parsed:
            f.write(json.dumps(t, ensure_ascii=True) + "\n")
    harden_permissions(OUT / "targets.jsonl")

    for t in parsed:
        if t["root_domains"]:
            with open(RECON_INPUT / f"{t['handle']}.txt", "w", encoding="utf-8") as f:
                f.write("\n".join(t["root_domains"]) + "\n")

    if scope_events:
        print(f"[*] Scope watcher: {len(scope_events)} program change(s) detected in last cycle")

    if args.queue:
        actionable = [t for t in parsed if t["recon_mode"] in ("full", "probe") and t["root_domains"]]
        passive = [t for t in parsed if t["recon_mode"] == "passive" and t["root_domains"]]
        with open(args.queue, "w", encoding="utf-8") as f:
            for t in actionable + passive:
                f.write(t["handle"] + "\n")
        print(f"[+] Overnight queue: {len(actionable)} active + {len(passive)} passive -> {args.queue}")

    modes = {"full": 0, "probe": 0, "passive": 0}
    for t in parsed:
        modes[t["recon_mode"]] += 1
    paid_n = sum(1 for t in parsed if t["offers_bounties"])
    vdp_n = len(parsed) - paid_n
    with_roots = sum(1 for t in parsed if t["root_domains"])
    print(f"\n[+] Parsed {len(parsed)} HackerOne programs ({paid_n} Paid, {vdp_n} VDP, {with_roots} with network domains) -> {OUT / 'targets.jsonl'}")
    print(f"    Recon modes: full={modes['full']}  probe={modes['probe']}  passive-only={modes['passive']}")

    print(f"\n{'HANDLE':<28} {'TYPE':<5} {'MODE':<8} {'BOUNTY':>8} {'WC':>4} {'DOMAINS':>8}  POLICY")
    print("-" * 82)
    for t in parsed[:25]:
        kind = "PAID" if t["offers_bounties"] else "VDP"
        print(f"{t['handle']:<28} {kind:<5} {t['recon_mode']:<8} {str(t['max_bounty']):>8} "
              f"{len(t['wildcards']):>4} {len(t['root_domains']):>8}  {t['automation_policy']}")
    if len(parsed) > 25:
        print(f"  ... and {len(parsed) - 25} more")


if __name__ == "__main__":
    main()
