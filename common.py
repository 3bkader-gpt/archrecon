"""
archrecon.common — single source of truth for paths, config, and helpers.

Every module imports from here. To move the project, set ARCHRECON_HOME.
To add a new program source:  see sources/README.md
To add a new deep-dive module: see deepdive/deepdive.py (one function + flag)
"""
import ipaddress
import json
import os
import re
import shutil
import socket
import sys
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

# Ensure /usr/local/bin and user tool paths are prioritized over default /usr/bin
if sys.platform != "win32":
    extra_dirs = ["/usr/local/bin", str(Path.home() / ".local/bin"), str(Path.home() / "go/bin")]
    cur_path = os.environ.get("PATH", "")
    parts = cur_path.split(":") if cur_path else []
    to_add = [d for d in extra_dirs if d not in parts]
    if to_add:
        os.environ["PATH"] = ":".join(to_add) + (":" + cur_path if cur_path else "")


def find_tool(name):
    """Find tool binary, prioritizing /usr/local/bin (ProjectDiscovery vs OS packages)."""
    local_bin = Path("/usr/local/bin") / name
    if local_bin.exists() and os.access(local_bin, os.X_OK):
        return str(local_bin)
    return shutil.which(name) or name


# ---------------------------------------------------------------- paths
ROOT = Path(os.environ.get("ARCHRECON_HOME") or Path(__file__).resolve().parent)
DATA = ROOT / "data"
RUN = ROOT / "run"
OUT = RUN / "out"
RECON = RUN / "recon"
STATE = RUN / "state"
LOGS = RUN / "logs"
DD = RUN / "deepdive"
CONFIG_DIR = ROOT / "config"
SOURCES_DIR = ROOT / "sources"

def harden_permissions(path, is_dir: bool = False):
    """Enforce owner-only POSIX permissions (0700 dirs, 0600 files) cleanly."""
    if os.name == "nt" or not path:
        return
    try:
        p = Path(path)
        if not p.exists():
            return
        mode = 0o700 if (is_dir or p.is_dir()) else 0o600
        os.chmod(p, mode)
    except Exception:
        pass


for _d in (DATA, RUN, OUT, RECON, STATE, LOGS, DD, CONFIG_DIR):
    _d.mkdir(parents=True, exist_ok=True)
    harden_permissions(_d, is_dir=True)

# ---------------------------------------------------------------- config
CONFIG = json.loads((CONFIG_DIR / "config.json").read_text(encoding="utf-8"))


def load_env(path=None):
    """Minimal .env loader (KEY=VALUE lines). Safe to call multiple times."""
    path = Path(path or ROOT / ".env")
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


# ---------------------------------------------------------------- auth sessions
def load_auth_sessions():
    """config/auth_sessions.json: handle-or-domain -> {cookies, headers}."""
    f = CONFIG_DIR / "auth_sessions.json"
    if not f.exists():
        return {}
    try:
        return json.loads(f.read_text(encoding="utf-8"))
    except Exception:
        return {}


AUTH_SESSIONS = load_auth_sessions()


def _session_dict_to_headers(sess) -> dict:
    if not isinstance(sess, dict):
        return {}
    out = {}
    if sess.get("cookies"):
        out["Cookie"] = str(sess["cookies"])
    for k, v in (sess.get("headers") or {}).items():
        out[str(k)] = str(v)
    return out


def auth_for(handle, hostname):
    """Return {'Cookie': ... , extra headers} for a program/host, or {}."""
    sessions = load_auth_sessions() or AUTH_SESSIONS
    for key, sess in sessions.items():
        key_l = key.lower()
        if key_l == (handle or "").lower() or \
                (hostname and (hostname == key_l or hostname.endswith("." + key_l))):
            if isinstance(sess, dict) and isinstance(sess.get("user_a"), dict):
                return _session_dict_to_headers(sess["user_a"])
            return _session_dict_to_headers(sess)
    return {}


def auth_pair_for(handle, hostname) -> tuple[dict, dict]:
    """Return (user_a_headers, user_b_headers) from auth_sessions.json for two-account QA checks."""
    sessions = load_auth_sessions() or AUTH_SESSIONS
    h_low = (handle or "").lower()
    host_low = (hostname or "").lower()
    for base_k in (h_low, host_low):
        if not base_k:
            continue
        entry = sessions.get(base_k)
        if isinstance(entry, dict) and isinstance(entry.get("user_a"), dict) and isinstance(entry.get("user_b"), dict):
            return _session_dict_to_headers(entry["user_a"]), _session_dict_to_headers(entry["user_b"])
        ka = sessions.get(f"{base_k}:user_a") or sessions.get(f"{base_k}_user_a")
        kb = sessions.get(f"{base_k}:user_b") or sessions.get(f"{base_k}_user_b")
        if isinstance(ka, dict) and isinstance(kb, dict):
            return _session_dict_to_headers(ka), _session_dict_to_headers(kb)
    return {}, {}


# ---------------------------------------------------------------- misc
def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg):
    print(f"[{now_iso()}] {msg}", flush=True)


def tg(message):
    """Fire-and-forget Telegram alert via notify/tg.py (env must be loaded)."""
    import subprocess
    try:
        subprocess.run([sys.executable, str(ROOT / "notify" / "tg.py"), message],
                       capture_output=True, timeout=40)
    except Exception:
        pass


def readjl(path):
    """Read a JSONL file into a list (missing file -> [])."""
    p = Path(path)
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").split("\n") if l.strip()]


def atomic_json_dump(path, data, indent=2):
    """Atomically dump data to JSON file via a temporary file and atomic replace."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(f"{p.suffix}.tmp_{os.getpid()}")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=indent)
        harden_permissions(tmp)
        tmp.replace(p)
        harden_permissions(p)
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except Exception:
                pass
        raise


COMMON_MULTI_TLDS = {
    "co.uk", "gov.uk", "ac.uk", "org.uk", "ltd.uk", "me.uk", "net.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "com.br", "gov.br", "org.br", "net.br", "edu.br",
    "com.mx", "gob.mx", "edu.mx", "org.mx", "net.mx",
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in",
    "com.sg", "edu.sg", "gov.sg", "net.sg", "org.sg",
    "co.za", "gov.za", "org.za", "net.za", "ac.za",
    "com.tr", "edu.tr", "gov.tr", "org.tr", "net.tr",
    "com.tw", "org.tw", "gov.tw", "edu.tw", "net.tw",
    "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk",
    "co.kr", "ne.kr", "or.kr", "go.kr", "re.kr",
    "com.ar", "gov.ar", "org.ar", "net.ar",
    "com.co", "gov.co", "org.co", "net.co",
    "com.eg", "gov.eg", "edu.eg", "org.eg", "sci.eg",
    "com.my", "gov.my", "org.my", "net.my", "edu.my",
    "com.ph", "gov.ph", "org.ph", "net.ph", "edu.ph",
    "com.pk", "gov.pk", "org.pk", "net.pk", "edu.pk",
    "com.ng", "gov.ng", "org.ng", "net.ng", "edu.ng",
    "com.pe", "com.uy", "com.ve", "com.cl", "com.ec",
    "com.bo", "com.py", "com.do", "com.gt", "com.cr",
    "com.sv", "com.hn", "com.ni", "com.pa",
}


def extract_root_domain(host_or_url: str) -> str:
    """Accurately extracts registrable root domain handling gTLDs and ccTLDs."""
    if not host_or_url:
        return ""
    h = str(host_or_url).strip().lower()
    if "://" in h:
        try:
            h = urllib.parse.urlparse(h).hostname or ""
        except Exception:
            pass
    h = h.split(":")[0].strip(".")
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    if all(p.isdigit() for p in parts):
        return h

    last_two = f"{parts[-2]}.{parts[-1]}"
    if last_two in COMMON_MULTI_TLDS and len(parts) >= 3:
        return f"{parts[-3]}.{last_two}"

    return f"{parts[-2]}.{parts[-1]}"


_LITERAL_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def is_non_routable_ip(ip_str: str) -> bool:
    """Return True if *ip_str* is loopback, RFC1918 private, link-local, CGNAT, or reserved."""
    if not ip_str:
        return False
    raw = str(ip_str).strip().lstrip("[").rstrip("]")
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_reserved
        or ip.is_multicast
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    return False


def check_host_non_routable(
    host_or_url: str,
    *,
    allow_literal_loopback: bool = False,
    dns_cache: dict | None = None,
) -> tuple[bool, str]:
    """Check whether *host_or_url* is or resolves via DNS to a non-routable IP.

    When *allow_literal_loopback* is True, explicit ``127.0.0.1`` / ``localhost`` /
    ``::1`` literals are permitted (preserving local unit-test mock servers),
    while external domain names (e.g. ``admin.dev.example.com``) that resolve to
    ``127.0.0.1`` or RFC1918 space are still blocked.
    """
    if not host_or_url:
        return False, ""
    raw = str(host_or_url).strip()
    host = ""
    if "://" in raw:
        try:
            host = (urllib.parse.urlparse(raw).hostname or "").strip().lower()
        except Exception:
            host = ""
    if not host:
        host = raw.split("/")[0].split(":")[0].strip("[] ").lower()
    if not host:
        return False, ""

    if allow_literal_loopback and host in _LITERAL_LOOPBACK_HOSTS:
        return False, ""

    if is_non_routable_ip(host):
        return True, f"literal non-routable IP ({host})"

    try:
        ipaddress.ip_address(host)
        return False, ""
    except ValueError:
        pass

    cache_key = host
    if dns_cache is not None and cache_key in dns_cache:
        ips = dns_cache[cache_key]
    else:
        ips = []
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except Exception:
            try:
                infos = socket.getaddrinfo(host, None)
            except Exception:
                infos = []
        seen: set[str] = set()
        for info in infos:
            addr = info[4][0] if info and len(info) > 4 and info[4] else ""
            if addr and addr not in seen:
                seen.add(addr)
                ips.append(addr)
        if dns_cache is not None:
            dns_cache[cache_key] = ips

    for ip in ips:
        if is_non_routable_ip(ip):
            return True, f"DNS {host} -> {ip}"
    return False, ""


_RATE_LIMIT_RPS_RE = re.compile(
    r"(?:(?:max(?:imum)?|up\s+to|no\s+more\s+than|limit(?:ed)?\s+to|under|at\s+most|<=?)\s*)?"
    r"(\d+(?:\.\d+)?)\s*(?:requests?\s*(?:per|/)\s*(?:sec(?:ond)?|s)|req\s*/\s*s|rps)\b",
    re.I,
)
_RATE_LIMIT_RPM_RE = re.compile(
    r"(?:(?:max(?:imum)?|up\s+to|no\s+more\s+than|limit(?:ed)?\s+to|under|at\s+most|<=?)\s*)?"
    r"(\d+(?:\.\d+)?)\s*(?:requests?\s*(?:per|/)\s*(?:min(?:ute)?|m)|req\s*/\s*min|rpm)\b",
    re.I,
)


def extract_policy_rate_limit(roe_text: str):
    """Extract the strictest explicit request-per-second limit stated in RoE text, or None."""
    if not roe_text:
        return None
    candidates = []
    for m in _RATE_LIMIT_RPS_RE.finditer(roe_text):
        try:
            val = float(m.group(1))
            if 0.05 <= val <= 500.0:
                candidates.append(val)
        except (ValueError, TypeError):
            pass
    for m in _RATE_LIMIT_RPM_RE.finditer(roe_text):
        try:
            val = float(m.group(1)) / 60.0
            if 0.05 <= val <= 500.0:
                candidates.append(round(val, 3))
        except (ValueError, TypeError):
            pass
    return min(candidates) if candidates else None


def load_program_record(program_handle):
    """Load program record from OUT/targets.jsonl by handle, or return None."""
    if not program_handle:
        return None
    h_str = str(program_handle).strip()
    if not h_str or h_str.lower() in ("general", "unknown", "none"):
        return None
    targets_file = OUT / "targets.jsonl"
    if not targets_file.exists():
        return None
    try:
        h_low = h_str.lower()
        for line in targets_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if str(rec.get("handle") or "").strip().lower() == h_low:
                return rec
    except Exception:
        pass
    return None


def _parse_scope_pattern(pattern) -> tuple[bool, str]:
    if isinstance(pattern, dict):
        pattern = pattern.get("endpoint") or pattern.get("asset_identifier") or pattern.get("target") or ""
    pat = str(pattern or "").strip().lower().lstrip(".")
    if not pat:
        return False, ""
    if "://" in pat:
        pat = (urllib.parse.urlparse(pat).hostname or pat).lower()
    pat = pat.split("/")[0].split(":")[0].strip(".")
    if pat.startswith("*."):
        return True, pat[2:].strip(".")
    return False, pat


def _host_matches_pattern(host: str, pattern) -> bool:
    is_wc, base = _parse_scope_pattern(pattern)
    if not base:
        return False
    return host == base or host.endswith("." + base)


def is_host_in_program_scope(url_or_host: str, prog, *, fail_closed_on_missing: bool = False):
    """Verify whether target host is permitted under program's parsed scope rules."""
    if not prog:
        if fail_closed_on_missing:
            return False, "missing_program_record"
        return True, "no_program_record"
    raw = str(url_or_host or "").strip()
    if not raw:
        return False, "missing_target_host"
    if "://" not in raw:
        raw = "https://" + raw
    host = (urllib.parse.urlsplit(raw).hostname or "").strip(".").lower()
    if not host:
        return False, "missing_target_host"

    oos_list = list(prog.get("out_of_scope") or []) + list(prog.get("out_of_scope_wildcards") or [])
    exact_oos: list = []
    wildcard_oos: list = []
    for oos in oos_list:
        is_wc, base = _parse_scope_pattern(oos)
        if not base:
            continue
        if is_wc:
            wildcard_oos.append((oos, base))
        else:
            exact_oos.append((oos, base))

    # 1. Exact out_of_scope entries always reject matching hosts/subdomains first.
    for oos, base in exact_oos:
        if host == base or host.endswith("." + base):
            return False, f"out_of_scope:{oos}"

    has_scope_keys = any(k in prog for k in ("in_scope_hosts", "in_scope_wildcards", "wildcards", "urls", "root_domains"))
    positive = (
        list(prog.get("in_scope_hosts") or [])
        + list(prog.get("in_scope_wildcards") or [])
        + list(prog.get("wildcards") or [])
        + list(prog.get("urls") or [])
        + list(prog.get("root_domains") or [])
    )
    if not positive:
        for oos, base in wildcard_oos:
            if host == base or host.endswith("." + base):
                return False, f"out_of_scope:{oos}"
        if has_scope_keys:
            return False, "empty_program_scope"
        return True, "scope_unlisted"

    # 2. Explicitly listed in-scope hosts (e.g. sandbox.target.example, collections.target.example)
    #    take precedence over broad wildcard exclusions like *.target.example / *.target2.example.
    for item in positive:
        is_wc, base = _parse_scope_pattern(item)
        if not is_wc and base and host == base:
            return True, "in_scope"

    # 3. Wildcard out_of_scope blocks non-explicitly-listed subdomains.
    for oos, base in wildcard_oos:
        if host == base or host.endswith("." + base):
            return False, f"out_of_scope:{oos}"

    # 4. Remaining wildcard / root_domain positive patterns.
    for item in positive:
        if _host_matches_pattern(host, item):
            return True, "in_scope"

    return False, f"host_not_in_scope:{host}"


def is_host_bounty_eligible(url_or_host: str, prog, *, fail_closed_on_missing: bool = False):
    """Verify host is both in-scope AND eligible for paid bounty (rejecting VDP / No-Bounty tiers)."""
    ok, reason = is_host_in_program_scope(url_or_host, prog, fail_closed_on_missing=fail_closed_on_missing)
    if not ok:
        return False, reason
    if not prog:
        return True, reason
    if prog.get("offers_bounties") is False and not prog.get("paid"):
        return False, "program_no_bounty"

    raw = str(url_or_host or "").strip()
    if "://" not in raw:
        raw = "https://" + raw
    host = (urllib.parse.urlsplit(raw).hostname or "").strip(".").lower()

    structured = [
        x for x in list(prog.get("urls") or []) + list(prog.get("wildcards") or [])
        if isinstance(x, dict) and ("eligible_for_bounty" in x or "tier" in x)
    ]
    if not structured:
        return True, "bounty_eligible"

    def _entry_is_paid(entry: dict) -> bool:
        if "eligible_for_bounty" in entry:
            return bool(entry.get("eligible_for_bounty"))
        return str(entry.get("tier") or "").strip().lower() not in ("no bounty", "vdp", "none")

    exact_matches = [
        e for e in structured
        if not _parse_scope_pattern(e)[0] and _parse_scope_pattern(e)[1] == host
    ]
    if exact_matches:
        if any(_entry_is_paid(e) for e in exact_matches):
            return True, "bounty_eligible"
        return False, f"asset_no_bounty:{host}"

    wc_matches = [e for e in structured if _host_matches_pattern(host, e)]
    if wc_matches:
        if any(_entry_is_paid(e) for e in wc_matches):
            return True, "bounty_eligible"
        return False, f"asset_no_bounty:{host}"

    return True, "bounty_eligible"


def check_action_policy(action: str, program_handle=None, target_url=None, prog=None) -> dict:
    """
    Fail-closed policy & scope gate for ArchRecon actions:
      - action='passive': metadata/CT discovery only (always allowed)
      - action='httpx_probe' | 'deepdive_read': blocked for forbidden/passive
      - action='active_fuzz': requires automation_policy=='allowed' & recon_mode=='full'
        (unless explicit ARCHRECON_ALLOW_PROBE_FUZZ=1 opt-in for unknown/restricted)
    """
    resolved = prog if prog is not None else load_program_record(program_handle)
    if resolved is None:
        return {
            "allowed": True,
            "reason": "no_program_record",
            "policy": "unknown",
            "recon_mode": "probe",
            "rate_limit_rps": None,
            "effective_rps": None,
        }

    policy = (resolved.get("automation_policy") or "unknown").strip().lower()
    mode = (resolved.get("recon_mode") or "probe").strip().lower()
    rps = resolved.get("rate_limit_rps")
    if rps is None and resolved.get("policy_notes"):
        rps = extract_policy_rate_limit(str(resolved.get("policy_notes")))

    if target_url:
        in_scope, scope_reason = is_host_in_program_scope(target_url, resolved)
        if not in_scope:
            return {
                "allowed": False,
                "reason": scope_reason,
                "policy": policy,
                "recon_mode": mode,
                "rate_limit_rps": rps,
                "effective_rps": rps,
            }

    effective_rps = rps
    if effective_rps is None and policy in ("restricted", "unknown"):
        effective_rps = 10.0

    if action == "passive":
        return {
            "allowed": True,
            "reason": "passive_allowed",
            "policy": policy,
            "recon_mode": mode,
            "rate_limit_rps": rps,
            "effective_rps": effective_rps,
        }

    if policy == "forbidden" or mode == "passive":
        return {
            "allowed": False,
            "reason": f"blocked_by_policy:{policy}/{mode}",
            "policy": policy,
            "recon_mode": mode,
            "rate_limit_rps": rps,
            "effective_rps": effective_rps,
        }

    if action == "workflow_probe":
        workflow_rps = min(float(rps), 3.0) if rps is not None else 3.0
        strict_mode = os.environ.get("ARCHRECON_WORKFLOW_STRICT", "").strip() == "1"
        allow_restricted = os.environ.get("ARCHRECON_ALLOW_RESTRICTED_WORKFLOW", "").strip() == "1"
        explicit_allowed = (
            (policy == "allowed" and mode == "full")
            or bool(resolved.get("active_fuzz_allowed"))
        )
        if policy == "restricted" and not allow_restricted:
            return {
                "allowed": False,
                "dry_run": True,
                "reason": f"workflow_probe_dry_run:{policy}/{mode}",
                "policy": policy,
                "recon_mode": mode,
                "rate_limit_rps": rps,
                "effective_rps": workflow_rps,
            }
        if strict_mode and not explicit_allowed:
            return {
                "allowed": False,
                "dry_run": True,
                "reason": f"workflow_probe_strict_denied:{policy}/{mode}",
                "policy": policy,
                "recon_mode": mode,
                "rate_limit_rps": rps,
                "effective_rps": workflow_rps,
            }
        return {
            "allowed": True,
            "dry_run": False,
            "reason": "workflow_probe_allowed",
            "policy": policy,
            "recon_mode": mode,
            "rate_limit_rps": rps,
            "effective_rps": workflow_rps,
        }

    if action == "active_fuzz":
        allow_probe_fuzz = os.environ.get("ARCHRECON_ALLOW_PROBE_FUZZ", "").strip() == "1"
        explicit_allowed = (
            (policy == "allowed" and mode == "full")
            or bool(resolved.get("active_fuzz_allowed"))
        )
        if not explicit_allowed and not (allow_probe_fuzz and mode == "probe"):
            return {
                "allowed": False,
                "reason": f"active_fuzz_denied_policy:{policy}/{mode}",
                "policy": policy,
                "recon_mode": mode,
                "rate_limit_rps": rps,
                "effective_rps": effective_rps,
            }

    return {
        "allowed": True,
        "reason": "allowed",
        "policy": policy,
        "recon_mode": mode,
        "rate_limit_rps": rps,
        "effective_rps": effective_rps,
    }


_WORDLIST_CACHE: dict[str, tuple[str, ...]] = {}


def load_archhunter_wordlist(filename: str, limit: int = 50) -> list[str]:
    """Load non-comment, deduplicated lines from config/archhunter_wordlists/<filename>."""
    name = str(filename or "").strip()
    if not name or "/" in name or "\\" in name or ".." in name:
        return []
    cached = _WORDLIST_CACHE.get(name)
    if cached is None:
        wl_path = CONFIG_DIR / "archhunter_wordlists" / name
        if not wl_path.is_file():
            return []
        entries: list[str] = []
        seen: set[str] = set()
        for raw in wl_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line in seen:
                continue
            seen.add(line)
            entries.append(line)
        cached = tuple(entries)
        _WORDLIST_CACHE[name] = cached
    return list(cached[: max(1, int(limit or len(cached) or 1))]) if limit else list(cached)
