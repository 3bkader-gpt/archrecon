#!/usr/bin/env python3
"""
Zero-JVM Mobile App Binary Analyzer, apkeep 1.1.0 Connector & Old-Release Archaeology
(Phase 12.1 & Phase 13.2).

Extracts high-value attack surface from Android `.apk` and iOS `.ipa` archives
under strict < 80 MB RAM bounds with pure Python (`zipfile`, `struct`, `plistlib`):
  - Binary AndroidManifest.xml (AXML) parser + plain XML fallback:
    package, version, debuggable/allowBackup, exported components, custom URI schemes.
  - Streaming `classes*.dex`, `assets/`, and Mach-O UTF-8 string scanner for
    internal APIs, GraphQL endpoints, Firebase/S3 URLs, and SecretSieve secrets.
  - Automated `apkeep 1.1.0` downloader (`~/.local/bin/apkeep`) + version snapshot
    caching (`run/deepdive/mobile_versions/<handle>.json`) + legacy `v1` endpoint diffing
    with RoE-gated (`deepdive_read`) liveness probing.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ai.sanitization import redact_sensitive_text  # noqa: E402
from ai.secret_scanner import scan_text_for_secrets  # noqa: E402
from common import (  # noqa: E402
    CONFIG,
    DATA,
    DD,
    RECON,
    atomic_json_dump,
    check_action_policy,
    find_tool,
    harden_permissions,
    is_host_in_program_scope,
    now_iso,
)

MOBILE_APPS_DIR = DATA / "mobile_apps"
MOBILE_VERSIONS_DIR = DD / "mobile_versions"
MOBILE_FINDINGS_OUT = DD / "mobile_findings.jsonl"

_URL_RE = re.compile(r"https?://[a-z0-9][a-z0-9._:-]{2,180}(?:/[^\s\"'<>\\)]*)?", re.I)
_REL_API_RE = re.compile(
    r"(?<![a-z0-9])(/(?:api|v\d+|graphql|gql|internal|mobile|legacy|oauth|sso)[a-z0-9_./{}-]{1,120})",
    re.I,
)
_BUCKET_RE = re.compile(
    r"(?:https?://)?([a-z0-9.-]+(?:\.s3\.amazonaws\.com|\.firebaseio\.com|\.appspot\.com|\.storage\.googleapis\.com))",
    re.I,
)
_LEGACY_PATH_RE = re.compile(r"/(?:v1|v2|mobile|legacy|internal)/", re.I)
_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e]{6,512}")
_NOISE_HOSTS = {
    "schemas.android.com", "www.w3.org", "xml.org", "apache.org",
    "purl.org", "example.com", "localhost", "127.0.0.1", "play.google.com",
    "itunes.apple.com", "apps.apple.com", "developer.android.com",
}


def find_apkeep_binary() -> Optional[str]:
    """Locate `apkeep` CLI binary (~/.local/bin/apkeep or PATH)."""
    cand = Path.home() / ".local" / "bin" / "apkeep"
    if cand.exists() and os.access(cand, os.X_OK):
        return str(cand)
    found = shutil.which("apkeep") or find_tool("apkeep")
    if found and Path(found).exists():
        return str(found)
    return shutil.which(found) if found else None


def _read_string_pool(buf: bytes, offset: int, chunk_size: int) -> List[str]:
    """Decode Android AXML RES_STRING_POOL_TYPE (UTF-8 or UTF-16LE)."""
    if offset + 28 > len(buf):
        return []
    _ctype, hdr_size, _sz, str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<HHIIIIII", buf, offset
    )
    is_utf8 = bool(flags & (1 << 8))
    offsets_base = offset + hdr_size
    pool_data_base = offset + strings_start
    strings: List[str] = []

    for i in range(str_count):
        off_pos = offsets_base + i * 4
        if off_pos + 4 > offset + chunk_size or off_pos + 4 > len(buf):
            strings.append("")
            continue
        str_off = struct.unpack_from("<I", buf, off_pos)[0]
        p = pool_data_base + str_off
        if p >= len(buf):
            strings.append("")
            continue
        try:
            if is_utf8:
                # 1-2 byte UTF-16 length + 1-2 byte UTF-8 byte length
                for _ in range(2):
                    if p < len(buf):
                        b = buf[p]
                        p += 1
                        if b & 0x80:
                            p += 1
                end = buf.find(b"\x00", p)
                if end == -1:
                    end = min(len(buf), p + 1024)
                strings.append(buf[p:end].decode("utf-8", errors="replace"))
            else:
                if p + 2 > len(buf):
                    strings.append("")
                    continue
                u16_len = struct.unpack_from("<H", buf, p)[0]
                p += 2
                if u16_len & 0x8000:
                    u16_len = ((u16_len & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]
                    p += 2
                byte_len = u16_len * 2
                raw = buf[p:min(len(buf), p + byte_len)]
                strings.append(raw.decode("utf-16-le", errors="replace"))
        except Exception:
            strings.append("")
    return strings


def parse_android_manifest(raw_bytes: bytes) -> Dict[str, Any]:
    """Parse AndroidManifest.xml whether compiled binary AXML (`0x0003`) or plain text XML."""
    out: Dict[str, Any] = {
        "package": "",
        "version_name": "",
        "version_code": "",
        "debuggable": False,
        "allow_backup": False,
        "exported_components": [],
        "deep_links": [],
    }
    if not raw_bytes:
        return out

    # Plain XML fallback (unpacked / synthetic test manifests)
    stripped = raw_bytes.lstrip()
    if stripped.startswith(b"<"):
        try:
            root = ET.fromstring(raw_bytes.decode("utf-8", errors="replace"))
            ns = "{http://schemas.android.com/apk/res/android}"
            out["package"] = root.attrib.get("package", "")
            out["version_name"] = root.attrib.get(f"{ns}versionName", root.attrib.get("versionName", ""))
            out["version_code"] = root.attrib.get(f"{ns}versionCode", root.attrib.get("versionCode", ""))
            app = root.find("application")
            if app is not None:
                dbg = str(app.attrib.get(f"{ns}debuggable", "false")).lower()
                bkp = str(app.attrib.get(f"{ns}allowBackup", "false")).lower()
                out["debuggable"] = dbg in ("true", "1")
                out["allow_backup"] = bkp in ("true", "1")
                for tag in ("activity", "service", "receiver", "provider"):
                    for comp in app.findall(tag):
                        cname = comp.attrib.get(f"{ns}name", comp.attrib.get("name", ""))
                        exported = str(comp.attrib.get(f"{ns}exported", "")).lower()
                        has_intent = comp.find("intent-filter") is not None
                        if cname and (exported == "true" or (exported == "" and has_intent)):
                            out["exported_components"].append(f"{tag}:{cname}")
                        for data_el in comp.findall(".//data"):
                            scheme = data_el.attrib.get(f"{ns}scheme", data_el.attrib.get("scheme", ""))
                            host = data_el.attrib.get(f"{ns}host", data_el.attrib.get("host", ""))
                            path_val = data_el.attrib.get(f"{ns}pathPrefix", data_el.attrib.get(f"{ns}path", ""))
                            if scheme or host:
                                out["deep_links"].append(f"{scheme}://{host}{path_val}")
            return out
        except Exception:
            pass

    if len(raw_bytes) < 8:
        return out
    chunk_type, _hdr_size, file_size = struct.unpack_from("<HHI", raw_bytes, 0)
    if chunk_type != 0x0003:
        return out

    limit = min(len(raw_bytes), file_size) if file_size >= 8 else len(raw_bytes)
    pos = 8
    strings: List[str] = []
    cur_component: Optional[Dict[str, Any]] = None

    while pos + 8 <= limit:
        ctype, chdr_sz, csize = struct.unpack_from("<HHI", raw_bytes, pos)
        if csize < 8 or pos + csize > limit:
            break
        if ctype == 0x0001:  # RES_STRING_POOL_TYPE
            strings = _read_string_pool(raw_bytes, pos, csize)
        elif ctype == 0x0102 and pos + 36 <= limit:  # RES_XML_START_ELEMENT_TYPE
            name_idx = struct.unpack_from("<I", raw_bytes, pos + 20)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", raw_bytes, pos + 24)
            tag_name = strings[name_idx] if name_idx < len(strings) else ""
            attrs_base = pos + 16 + attr_start
            attrs: Dict[str, Any] = {}
            for i in range(attr_count):
                ap = attrs_base + i * max(20, attr_size)
                if ap + 20 > pos + csize:
                    break
                _ns_idx, a_name_idx, a_raw_idx, _val_size, _res0, val_type, val_data = struct.unpack_from(
                    "<IIIHBBI", raw_bytes, ap
                )
                aname = strings[a_name_idx] if a_name_idx < len(strings) else ""
                if not aname:
                    continue
                if a_raw_idx < len(strings) and strings[a_raw_idx]:
                    aval: Any = strings[a_raw_idx]
                elif val_type == 0x03 and val_data < len(strings):
                    aval = strings[val_data]
                elif val_type == 0x12:  # TYPE_INT_BOOLEAN
                    aval = (val_data != 0)
                else:
                    aval = val_data
                attrs[aname] = aval

            if tag_name == "manifest":
                out["package"] = str(attrs.get("package") or "")
                out["version_name"] = str(attrs.get("versionName") or "")
                out["version_code"] = str(attrs.get("versionCode") or "")
            elif tag_name == "application":
                out["debuggable"] = bool(attrs.get("debuggable", False))
                out["allow_backup"] = bool(attrs.get("allowBackup", False))
            elif tag_name in ("activity", "service", "receiver", "provider"):
                cname = str(attrs.get("name") or "")
                exp = attrs.get("exported")
                cur_component = {
                    "tag": tag_name,
                    "name": cname,
                    "exported": (exp is True or str(exp).lower() == "true"),
                    "explicit": exp is not None,
                    "has_intent": False,
                }
                if cur_component["exported"] and cname:
                    out["exported_components"].append(f"{tag_name}:{cname}")
            elif tag_name == "intent-filter" and cur_component:
                cur_component["has_intent"] = True
                if not cur_component["explicit"] and cur_component["name"]:
                    item = f"{cur_component['tag']}:{cur_component['name']}"
                    if item not in out["exported_components"]:
                        out["exported_components"].append(item)
            elif tag_name == "data":
                scheme = str(attrs.get("scheme") or "")
                host = str(attrs.get("host") or "")
                path_val = str(attrs.get("pathPrefix") or attrs.get("path") or "")
                if scheme or host:
                    out["deep_links"].append(f"{scheme}://{host}{path_val}")

        elif ctype == 0x0103 and pos + 24 <= limit:  # RES_XML_END_ELEMENT_TYPE
            name_idx = struct.unpack_from("<I", raw_bytes, pos + 20)[0]
            tag_name = strings[name_idx] if name_idx < len(strings) else ""
            if tag_name in ("activity", "service", "receiver", "provider"):
                cur_component = None

        pos += csize

    return out


def _scan_text_strings_for_intel(text_chunks: List[str], prog: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Extract URLs, API paths, cloud buckets, scoped hostnames, and redacted secrets."""
    urls: Set[str] = set()
    rel_paths: Set[str] = set()
    buckets: Set[str] = set()
    hosts: Set[str] = set()
    in_scope_hosts: Set[str] = set()
    secrets: List[Dict[str, Any]] = []
    seen_secret_previews: Set[str] = set()

    for chunk in text_chunks:
        if not chunk:
            continue
        for m in _URL_RE.finditer(chunk):
            u = m.group(0).rstrip(".,;)\"'")
            h = (urlparse(u).hostname or "").lower()
            if not h or h in _NOISE_HOSTS:
                continue
            urls.add(u)
            hosts.add(h)
            if prog:
                ok, reason = is_host_in_program_scope(h, prog)
                if ok and reason == "in_scope":
                    in_scope_hosts.add(h)
            path = urlparse(u).path
            if path and len(path) > 1:
                rel_paths.add(path)
        for m in _REL_API_RE.finditer(chunk):
            rel_paths.add(m.group(1))
        for m in _BUCKET_RE.finditer(chunk):
            buckets.add(m.group(1).lower())

        sec_res = scan_text_for_secrets(chunk, rel_path="mobile_strings.txt", max_findings=10)
        for f in sec_res.get("findings") or []:
            prev = redact_sensitive_text(str(f.get("match_preview") or f.get("redacted") or ""))
            if prev and prev not in seen_secret_previews:
                seen_secret_previews.add(prev)
                secrets.append({
                    "detector": f.get("detector") or f.get("rule_id") or "",
                    "severity": f.get("severity") or "MEDIUM",
                    "preview": prev,
                })

    return {
        "urls": sorted(urls)[:200],
        "endpoints": sorted(rel_paths)[:250],
        "cloud_buckets": sorted(buckets)[:40],
        "discovered_hosts": sorted(hosts)[:100],
        "in_scope_hosts": sorted(in_scope_hosts)[:100],
        "secrets": secrets[:20],
    }


def _stream_binary_printable_chunks(zf: zipfile.ZipFile, member: str, max_bytes: int = 18 * 1024 * 1024) -> List[str]:
    """Stream printable ASCII runs out of a DEX/Mach-O entry cleanly inside < 80MB RAM."""
    chunks: List[str] = []
    total = 0
    buf = b""
    with zf.open(member, "r") as fh:
        while total < max_bytes:
            block = fh.read(min(262144, max_bytes - total))
            if not block:
                break
            total += len(block)
            combined = buf + block
            # Keep last 256 bytes overlapping so URLs spanning chunk boundary stay intact
            split_at = max(0, len(combined) - 256) if len(block) == 262144 else len(combined)
            head = combined[:split_at]
            buf = combined[split_at:]
            runs = [m.group(0).decode("ascii", errors="ignore") for m in _PRINTABLE_ASCII_RE.finditer(head)]
            if runs:
                chunks.append("\n".join(runs))
        if buf:
            runs = [m.group(0).decode("ascii", errors="ignore") for m in _PRINTABLE_ASCII_RE.finditer(buf)]
            if runs:
                chunks.append("\n".join(runs))
    return chunks


def analyze_apk(apk_path: Path, prog: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Pure-Python `.apk` analyzer parsing AXML manifest + DEX/assets/XML strings."""
    text_chunks: List[str] = []
    manifest_info: Dict[str, Any] = {}

    with zipfile.ZipFile(apk_path, "r") as zf:
        names = zf.namelist()
        if "AndroidManifest.xml" in names:
            manifest_info = parse_android_manifest(zf.read("AndroidManifest.xml"))

        for name in names:
            low = name.lower()
            if low.startswith("classes") and low.endswith(".dex"):
                text_chunks.extend(_stream_binary_printable_chunks(zf, name))
            elif (low.startswith("assets/") or low.endswith((".json", ".xml", ".properties", ".config"))) and not low.endswith("androidmanifest.xml"):
                try:
                    info = zf.getinfo(name)
                    if info.file_size <= 1_500_000:
                        text_chunks.append(zf.read(name).decode("utf-8", errors="replace"))
                except Exception:
                    pass

    # Optional JADX deep escalation if installed locally
    jadx_bin = shutil.which("jadx")
    if jadx_bin and manifest_info.get("package"):
        # Bounded non-blocking check noted cleanly in metadata
        manifest_info["jadx_available"] = True

    intel = _scan_text_strings_for_intel(text_chunks, prog=prog)
    return {
        "platform": "android",
        "file": str(apk_path.name),
        "manifest": manifest_info,
        "version": manifest_info.get("version_name") or manifest_info.get("version_code") or "unknown",
        **intel,
        "analyzed_at": now_iso(),
    }


def analyze_ipa(ipa_path: Path, prog: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Pure-Python `.ipa` analyzer parsing Info.plist + Mach-O/resource strings."""
    text_chunks: List[str] = []
    plist_info: Dict[str, Any] = {
        "bundle_id": "",
        "version": "",
        "url_schemes": [],
        "ats_exceptions": [],
    }

    with zipfile.ZipFile(ipa_path, "r") as zf:
        names = zf.namelist()
        app_dirs: List[str] = []
        for n in names:
            if n.startswith("Payload/") and n.endswith("/Info.plist") and n.count("/") == 2:
                app_dirs.append(n.rsplit("/", 1)[0])
                try:
                    pl = plistlib.loads(zf.read(n))
                    plist_info["bundle_id"] = str(pl.get("CFBundleIdentifier") or "")
                    plist_info["version"] = str(pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion") or "")
                    for ut in pl.get("CFBundleURLTypes") or []:
                        if isinstance(ut, dict):
                            plist_info["url_schemes"].extend(str(s) for s in (ut.get("CFBundleURLSchemes") or []))
                    ats = pl.get("NSAppTransportSecurity") or {}
                    if isinstance(ats, dict):
                        if ats.get("NSAllowsArbitraryLoads"):
                            plist_info["ats_exceptions"].append("NSAllowsArbitraryLoads=true")
                        for dom in (ats.get("NSExceptionDomains") or {}).keys():
                            plist_info["ats_exceptions"].append(str(dom))
                except Exception:
                    pass

        for n in names:
            low = n.lower()
            is_main_bin = any(n == f"{ad}/{ad.split('/')[-1].replace('.app', '')}" for ad in app_dirs)
            if is_main_bin:
                text_chunks.extend(_stream_binary_printable_chunks(zf, n))
            elif low.endswith((".plist", ".json", ".js", ".config")) and "info.plist" not in low:
                try:
                    info = zf.getinfo(n)
                    if info.file_size <= 1_500_000:
                        raw = zf.read(n)
                        if low.endswith(".plist") and raw.startswith(b"bplist"):
                            text_chunks.append(json.dumps(plistlib.loads(raw), default=str))
                        else:
                            text_chunks.append(raw.decode("utf-8", errors="replace"))
                except Exception:
                    pass

    intel = _scan_text_strings_for_intel(text_chunks, prog=prog)
    return {
        "platform": "ios",
        "file": str(ipa_path.name),
        "info_plist": plist_info,
        "version": plist_info.get("version") or "unknown",
        **intel,
        "analyzed_at": now_iso(),
    }


def _enforce_apk_cache_budget(cache_dir: Path) -> None:
    """Keep mobile binary cache bounded by config.mobile.max_apk_cache_mb."""
    max_mb = float(CONFIG.get("mobile", {}).get("max_apk_cache_mb", 350))
    max_bytes = int(max_mb * 1024 * 1024)
    files = [p for p in cache_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".apk", ".ipa", ".xapk")]
    files.sort(key=lambda p: p.stat().st_mtime)
    total = sum(p.stat().st_size for p in files)
    for p in files:
        if total <= max_bytes:
            break
        try:
            sz = p.stat().st_size
            p.unlink()
            total -= sz
        except Exception:
            pass


def fetch_apk_with_apkeep(
    package_id: str,
    dest_dir: Path,
    version: Optional[str] = None,
    timeout: int = 120,
) -> Optional[Path]:
    """Download an APK via apkeep (`-d apk-pure`) into `dest_dir` and return file Path."""
    apkeep_bin = find_apkeep_binary()
    if not apkeep_bin or not package_id:
        return None
    dest_dir.mkdir(parents=True, exist_ok=True)
    spec = f"{package_id}@{version}" if version else package_id
    before = {p.name for p in dest_dir.glob("*.apk")} | {p.name for p in dest_dir.glob("*.xapk")}
    try:
        subprocess.run(
            [apkeep_bin, "-a", spec, "-d", "apk-pure", str(dest_dir)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except Exception:
        return None
    after = [p for p in dest_dir.iterdir() if p.is_file() and p.suffix.lower() in (".apk", ".xapk")]
    new_files = [p for p in after if p.name not in before]
    cand = sorted(new_files or after, key=lambda p: p.stat().st_mtime, reverse=True)
    return cand[0] if cand else None


def discover_historical_apk_versions(package_id: str, max_versions: int = 2, timeout: int = 10) -> List[str]:
    """Query public APKPure package version history page to find older release version tags."""
    if not package_id:
        return []
    try:
        resp = requests.get(
            f"https://apkpure.com/{package_id}/versions",
            timeout=timeout,
            headers={"User-Agent": "Mozilla/5.0 ArchRecon/1.0"},
        )
        if resp.status_code != 200:
            return []
        versions = re.findall(r'data-dt-version=["\']([0-9][0-9A-Za-z._-]{1,30})["\']', resp.text)
        seen: Set[str] = set()
        out: List[str] = []
        for v in versions:
            if v not in seen:
                seen.add(v)
                out.append(v)
        # Skip index 0 (typically latest) and return up to max_versions older releases
        return out[1:1 + max_versions] if len(out) > 1 else []
    except Exception:
        return []


def diff_mobile_versions(snapshots: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Compare older mobile version snapshots against the newest snapshot (Phase 13.2)
    to surface deprecated/removed `/v1/`, `/mobile/`, `/legacy/` endpoints.
    """
    if len(snapshots) < 2:
        return {"deprecated_endpoints": [], "prioritized_legacy_endpoints": []}

    ordered = sorted(snapshots, key=lambda s: str(s.get("version") or ""))
    latest = ordered[-1]
    latest_eps = set(latest.get("endpoints") or []) | set(latest.get("urls") or [])

    older_eps: Set[str] = set()
    for snap in ordered[:-1]:
        older_eps.update(snap.get("endpoints") or [])
        older_eps.update(snap.get("urls") or [])

    deprecated = sorted(older_eps - latest_eps)
    prioritized = [ep for ep in deprecated if _LEGACY_PATH_RE.search(ep)] + [
        ep for ep in deprecated if not _LEGACY_PATH_RE.search(ep)
    ]
    return {
        "latest_version": latest.get("version"),
        "older_versions": [s.get("version") for s in ordered[:-1]],
        "deprecated_endpoints": deprecated[:150],
        "prioritized_legacy_endpoints": prioritized[:60],
    }


def probe_legacy_endpoints(
    endpoints: List[str],
    prog: Optional[Dict[str, Any]],
    base_urls: Optional[List[str]] = None,
    max_probes: int = 12,
) -> List[Dict[str, Any]]:
    """
    RoE-gated read-only GET/HEAD liveness verification on legacy mobile endpoints
    against in-scope hosts.
    """
    if not endpoints:
        return []
    res = check_action_policy("deepdive_read", prog=prog)
    if not res.get("allowed"):
        return []
    eff_rps = res.get("effective_rps") or 2.0
    delay = max(0.3, 1.0 / float(eff_rps))

    candidates: List[str] = []
    for ep in endpoints:
        if ep.startswith(("http://", "https://")):
            candidates.append(ep)
        elif base_urls:
            candidates.append(urljoin(base_urls[0].rstrip("/") + "/", ep.lstrip("/")))

    live: List[Dict[str, Any]] = []
    for url in candidates[:max_probes]:
        if prog:
            pol = check_action_policy("deepdive_read", prog=prog, target_url=url)
            if not pol.get("allowed"):
                continue
        try:
            r = requests.get(url, timeout=6, allow_redirects=False, headers={"User-Agent": "ArchRecon/1.0"})
            if r.status_code in (200, 401, 403, 405):
                live.append({
                    "url": url,
                    "status_code": r.status_code,
                    "content_type": (r.headers.get("Content-Type") or "").split(";")[0],
                })
            time.sleep(delay)
        except Exception:
            continue
    return live


def analyze_program_mobile_apps(
    prog: Dict[str, Any],
    package_id: Optional[str] = None,
    include_old_versions: bool = True,
    probe_legacy: bool = True,
    apps_dir: Path = MOBILE_APPS_DIR,
    versions_dir: Path = MOBILE_VERSIONS_DIR,
    findings_out: Optional[Path] = MOBILE_FINDINGS_OUT,
) -> Dict[str, Any]:
    """
    Analyze local `.apk`/`.ipa` files and/or fetch package via `apkeep` for a program,
    update lightweight version history, diff `v1` endpoints, export in-scope hosts
    to `run/recon/<handle>/mobile_hosts.txt`, and record redacted findings.
    """
    handle = str(prog.get("handle") or "unknown").strip().lower()
    prog_apps_dir = apps_dir / handle
    local_archives = (
        sorted(p for p in prog_apps_dir.glob("*") if p.suffix.lower() in (".apk", ".ipa"))
        if prog_apps_dir.exists() else []
    )

    # Identify package IDs from scope entries when not explicitly supplied
    pkg_ids: List[str] = [package_id] if package_id else []
    if not pkg_ids:
        for m in prog.get("mobile") or []:
            ep = str(m.get("endpoint") or "")
            plat = str(m.get("platform") or "")
            if plat == "GOOGLE_PLAY_APP_ID":
                if "id=" in ep:
                    pkg_ids.append(ep.split("id=")[-1].split("&")[0])
                elif "." in ep and "/" not in ep:
                    pkg_ids.append(ep)

    if not local_archives and pkg_ids and os.environ.get("ARCHRECON_DISABLE_APKEEP") != "1":
        for pid in pkg_ids[:2]:
            dl = fetch_apk_with_apkeep(pid, prog_apps_dir)
            if dl and dl.suffix.lower() == ".apk":
                local_archives.append(dl)
            if include_old_versions:
                for old_ver in discover_historical_apk_versions(pid, max_versions=1):
                    dl_old = fetch_apk_with_apkeep(pid, prog_apps_dir, version=old_ver)
                    if dl_old and dl_old.suffix.lower() == ".apk" and dl_old not in local_archives:
                        local_archives.append(dl_old)

    snapshots: List[Dict[str, Any]] = []
    versions_file = versions_dir / f"{handle}.json"
    if versions_file.exists():
        try:
            loaded = json.loads(versions_file.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                snapshots.extend(loaded)
        except Exception:
            pass

    known_files = {s.get("file") for s in snapshots}
    new_analyses: List[Dict[str, Any]] = []
    for arc in local_archives:
        if arc.name in known_files and not package_id:
            continue
        res = analyze_ipa(arc, prog=prog) if arc.suffix.lower() == ".ipa" else analyze_apk(arc, prog=prog)
        new_analyses.append(res)
        snapshots.append(res)

    if new_analyses:
        versions_dir.mkdir(parents=True, exist_ok=True)
        # Keep only compact snapshot fields on disk
        compact = [
            {
                "platform": s.get("platform"),
                "file": s.get("file"),
                "version": s.get("version"),
                "endpoints": s.get("endpoints", [])[:200],
                "urls": s.get("urls", [])[:150],
                "in_scope_hosts": s.get("in_scope_hosts", []),
                "analyzed_at": s.get("analyzed_at"),
            }
            for s in snapshots[-10:]
        ]
        atomic_json_dump(versions_file, compact, indent=1)
        if prog_apps_dir.exists():
            _enforce_apk_cache_budget(prog_apps_dir)

    diff_res = diff_mobile_versions(snapshots) if include_old_versions else {"deprecated_endpoints": [], "prioritized_legacy_endpoints": []}
    in_scope_hosts = sorted({h for s in snapshots for h in (s.get("in_scope_hosts") or [])})
    legacy_live: List[Dict[str, Any]] = []
    if probe_legacy and diff_res.get("prioritized_legacy_endpoints"):
        base_urls = [f"https://{h}" for h in in_scope_hosts[:2]]
        legacy_live = probe_legacy_endpoints(diff_res["prioritized_legacy_endpoints"], prog=prog, base_urls=base_urls)

    # Export verified in-scope mobile hosts to recon directory for httpx discovery
    if in_scope_hosts and handle != "unknown":
        recon_dir = RECON / handle
        recon_dir.mkdir(parents=True, exist_ok=True)
        mh_file = recon_dir / "mobile_hosts.txt"
        existing = set(mh_file.read_text(encoding="utf-8").splitlines()) if mh_file.exists() else set()
        merged = sorted(existing | set(in_scope_hosts))
        mh_file.write_text("\n".join(h for h in merged if h.strip()) + "\n", encoding="utf-8")
        harden_permissions(mh_file)

    summary = {
        "program": handle,
        "versions_analyzed": len(snapshots),
        "in_scope_hosts": in_scope_hosts,
        "endpoints": sorted({e for s in snapshots for e in (s.get("endpoints") or [])})[:120],
        "deprecated_legacy_endpoints": diff_res.get("prioritized_legacy_endpoints", [])[:40],
        "live_legacy_endpoints": legacy_live,
        "secrets": [sec for a in new_analyses for sec in (a.get("secrets") or [])][:20],
        "manifest": next((a.get("manifest") for a in new_analyses if a.get("manifest")), {}),
        "info_plist": next((a.get("info_plist") for a in new_analyses if a.get("info_plist")), {}),
        "analyzed_at": now_iso(),
    }

    if findings_out and (new_analyses or legacy_live or summary["secrets"]):
        findings_out.parent.mkdir(parents=True, exist_ok=True)
        with open(findings_out, "a", encoding="utf-8") as f:
            f.write(json.dumps(summary, ensure_ascii=False) + "\n")
        harden_permissions(findings_out)

    return summary
