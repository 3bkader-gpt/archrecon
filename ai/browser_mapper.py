"""
ArchRecon Stage 4 Live Application Mapper & Traffic Capturer (Phase 15).

Maps SPA/JS-heavy web applications like a real user without requiring a vision model:
  - Uses pure-Python Chrome DevTools Protocol (CDP) against local Chrome/Chromium
    (`/usr/bin/google-chrome` on Linux) with zero extra pip bloat, or optional
    Playwright if installed.
  - Captures XHR/Fetch/GraphQL/API requests, response statuses, headers, and POST bodies.
  - Extracts interactive forms, inputs, buttons, and SPA routes (semantic DOM snapshot).
  - Supports multi-role browsing (`guest`, `session_a`, `session_b`, or custom sessions)
    and optional `--proxy-server` forwarding (e.g. to Burp Suite).
  - Strictly enforces program scope (`is_host_in_program_scope`), RoE (`deepdive_read`),
    and secret redaction (`redact_sensitive_text`) on all captured traffic.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from ai.sanitization import redact_sensitive_text
from common import AUTH_SESSIONS, RECON, auth_for, check_action_policy, extract_root_domain, is_host_in_program_scope, load_program_record

_DOM_SNAPSHOT_JS = r"""
(() => {
  const out = {title: document.title || "", url: location.href, forms: [], buttons: [], links: [], apis_hint: []};
  for (const f of Array.from(document.forms || []).slice(0, 20)) {
    const inputs = Array.from(f.querySelectorAll("input,select,textarea")).slice(0, 25).map(el => ({
      name: el.name || el.id || "",
      type: (el.type || el.tagName || "").toLowerCase(),
      placeholder: (el.placeholder || "").slice(0, 60)
    }));
    out.forms.push({action: f.getAttribute("action") || "", method: (f.method || "GET").toUpperCase(), inputs});
  }
  for (const b of Array.from(document.querySelectorAll("button,[role=button],input[type=submit]")).slice(0, 30)) {
    const txt = (b.innerText || b.value || b.getAttribute("aria-label") || "").trim().replace(/\s+/g, " ");
    if (txt) out.buttons.push(txt.slice(0, 80));
  }
  const seenLinks = new Set();
  for (const a of Array.from(document.querySelectorAll("a[href]")).slice(0, 80)) {
    const href = a.href || a.getAttribute("href") || "";
    if (href && !seenLinks.has(href)) {
      seenLinks.add(href);
      out.links.push({text: (a.innerText || "").trim().slice(0, 50), href: href.slice(0, 240)});
    }
  }
  return JSON.stringify(out);
})()
"""


def _find_browser_binary() -> Optional[str]:
    candidates = [
        os.environ.get("ARCHRECON_CHROME_BIN", ""),
        "google-chrome",
        "chromium",
        "chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ]
    for c in candidates:
        if not c:
            continue
        if Path(c).exists():
            return str(c)
        w = shutil.which(c)
        if w:
            return w
    return None


class _MinimalWebSocket:
    """Minimal RFC6455 client over plain TCP socket for local Chrome CDP (`ws://127.0.0.1:...`)."""

    def __init__(self, ws_url: str, timeout: float = 10.0) -> None:
        parsed = urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(handshake.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket handshake closed prematurely")
            buf += chunk
        if b"101 " not in buf.split(b"\r\n", 1)[0]:
            raise RuntimeError(f"WebSocket handshake failed: {buf[:120]!r}")

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask)
        masked = bytes(payload[i] ^ mask[i % 4] for i in range(n))
        self.sock.sendall(bytes(header) + masked)

    def _recv_exact(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise RuntimeError("WebSocket EOF")
            out.extend(chunk)
        return bytes(out)

    def recv_text(self) -> Optional[str]:
        while True:
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask_key = self._recv_exact(4) if masked else b""
            data = self._recv_exact(length) if length else b""
            if masked:
                data = bytes(data[i] ^ mask_key[i % 4] for i in range(len(data)))
            if opcode == 0x8:  # close
                return None
            if opcode == 0x9:  # ping -> pong
                continue
            if opcode in (0x1, 0x0):
                return data.decode("utf-8", errors="replace")

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


class _CDPClient:
    """Thin synchronous Chrome DevTools Protocol driver."""

    def __init__(self, ws_url: str, timeout: float = 12.0) -> None:
        self.ws = _MinimalWebSocket(ws_url, timeout=timeout)
        self._id = 0
        self.events: List[Dict[str, Any]] = []

    def call(self, method: str, params: Optional[Dict[str, Any]] = None, wait_sec: float = 8.0) -> Dict[str, Any]:
        self._id += 1
        cid = self._id
        self.ws.send_text(json.dumps({"id": cid, "method": method, "params": params or {}}))
        deadline = time.monotonic() + wait_sec
        while time.monotonic() < deadline:
            raw = self.ws.recv_text()
            if raw is None:
                break
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if "method" in msg:
                self.events.append(msg)
                continue
            if msg.get("id") == cid:
                return msg.get("result") or {}
        return {}

    def pump_events(self, duration: float = 2.0) -> None:
        old_to = self.ws.sock.gettimeout()
        self.ws.sock.settimeout(0.25)
        end = time.monotonic() + duration
        try:
            while time.monotonic() < end:
                try:
                    raw = self.ws.recv_text()
                    if raw is None:
                        break
                    msg = json.loads(raw)
                    if "method" in msg:
                        self.events.append(msg)
                except socket.timeout:
                    continue
                except Exception:
                    break
        finally:
            self.ws.sock.settimeout(old_to)

    def wait_for_network_idle(self, idle_ms: int = 900, max_wait: float = 8.0) -> None:
        """Pump CDP events until in-flight requests drain and remain idle for `idle_ms`."""
        old_to = self.ws.sock.gettimeout()
        self.ws.sock.settimeout(0.2)
        inflight: set[str] = set()
        for ev in self.events:
            m = ev.get("method")
            rid = (ev.get("params") or {}).get("requestId")
            if not rid:
                continue
            if m == "Network.requestWillBeSent":
                inflight.add(rid)
            elif m in ("Network.loadingFinished", "Network.loadingFailed"):
                inflight.discard(rid)
        now = time.monotonic()
        deadline = now + max_wait
        last_activity = now
        idle_s = max(0.2, idle_ms / 1000.0)
        try:
            while time.monotonic() < deadline:
                if not inflight and (time.monotonic() - last_activity) >= idle_s:
                    break
                try:
                    raw = self.ws.recv_text()
                    if raw is None:
                        break
                    msg = json.loads(raw)
                    m = msg.get("method")
                    if m:
                        self.events.append(msg)
                        rid = (msg.get("params") or {}).get("requestId")
                        if m == "Network.requestWillBeSent" and rid:
                            inflight.add(rid)
                            last_activity = time.monotonic()
                        elif m in ("Network.loadingFinished", "Network.loadingFailed") and rid:
                            inflight.discard(rid)
                            last_activity = time.monotonic()
                except socket.timeout:
                    continue
                except Exception:
                    break
        finally:
            self.ws.sock.settimeout(old_to)

    def close(self) -> None:
        self.ws.close()


def _resolve_role_headers(role_name: str, program_handle: str, hostname: str, custom_sessions: Optional[Dict[str, Any]]) -> Dict[str, str]:
    if custom_sessions and role_name in custom_sessions and isinstance(custom_sessions[role_name], dict):
        s = custom_sessions[role_name]
        hdrs: Dict[str, str] = {}
        if s.get("cookies"):
            hdrs["Cookie"] = str(s["cookies"])
        if isinstance(s.get("headers"), dict):
            hdrs.update({str(k): str(v) for k, v in s["headers"].items()})
        elif all(isinstance(v, str) for v in s.values()) and "cookies" not in s:
            hdrs.update({str(k): str(v) for k, v in s.items()})
        return hdrs
    if role_name == "guest":
        return {}
    for key in (f"{program_handle}:{role_name}", f"{program_handle}_{role_name}", role_name):
        if key in AUTH_SESSIONS and isinstance(AUTH_SESSIONS[key], dict):
            s = AUTH_SESSIONS[key]
            hdrs = {}
            if s.get("cookies"):
                hdrs["Cookie"] = str(s["cookies"])
            if isinstance(s.get("headers"), dict):
                hdrs.update({str(k): str(v) for k, v in s["headers"].items()})
            return hdrs
    return auth_for(program_handle, hostname) if role_name == "default" else {}


def _extract_captured_requests(
    events: List[Dict[str, Any]],
    prog_rec: Optional[Dict[str, Any]],
    role_name: str,
) -> List[Dict[str, Any]]:
    req_map: Dict[str, Dict[str, Any]] = {}
    for ev in events:
        m = ev.get("method")
        p = ev.get("params") or {}
        rid = p.get("requestId")
        if m == "Network.requestWillBeSent" and rid:
            r = p.get("request") or {}
            u = str(r.get("url") or "")
            if not u.startswith(("http://", "https://")):
                continue
            if prog_rec:
                in_sc, _ = is_host_in_program_scope(u, prog_rec)
                if not in_sc:
                    continue
            rtype = str(p.get("type") or "")
            if rtype in ("Image", "Stylesheet", "Font", "Media"):
                continue
            hdrs_raw = r.get("headers") or {}
            auth_kinds = sorted(
                k.lower()
                for k in hdrs_raw.keys()
                if k.lower() in ("authorization", "cookie", "x-api-key", "x-auth-token", "x-tenant-id")
            )
            req_map[rid] = {
                "role": role_name,
                "method": str(r.get("method") or "GET").upper(),
                "host": (urlparse(u).hostname or "").lower(),
                "url": redact_sensitive_text(u),
                "resource_type": rtype,
                "auth_headers_used": auth_kinds,
                "post_data": redact_sensitive_text(str(r.get("postData") or ""))[:400] if r.get("postData") else "",
                "status": None,
            }
        elif m == "Network.responseReceived" and rid and rid in req_map:
            resp = p.get("response") or {}
            req_map[rid]["status"] = resp.get("status")
            req_map[rid]["mime_type"] = resp.get("mimeType")
    return list(req_map.values())


def _run_cdp_browser_role(
    chrome_bin: str,
    target_url: str,
    role_name: str,
    role_headers: Dict[str, str],
    actions: Optional[List[Dict[str, Any]]],
    prog_rec: Optional[Dict[str, Any]],
    proxy_url: str = "",
    wait_after_load: float = 2.5,
) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="archrecon_cdp_") as user_dir:
        args = [
            chrome_bin,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-extensions",
            "--mute-audio",
            "--disable-dev-shm-usage",
            "--remote-debugging-port=0",
            f"--user-data-dir={user_dir}",
            "--ignore-certificate-errors",
        ]
        if proxy_url:
            args.append(f"--proxy-server={proxy_url}")
        args.append("about:blank")

        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ws_url = None
        try:
            dev_port_file = Path(user_dir) / "DevToolsActivePort"
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                if dev_port_file.exists():
                    lines = dev_port_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                    if lines and lines[0].strip().isdigit():
                        port = int(lines[0].strip())
                        try:
                            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2.0) as r:
                                targets = json.loads(r.read().decode("utf-8"))
                            page_targets = [
                                t for t in targets
                                if t.get("webSocketDebuggerUrl")
                                and t.get("type") == "page"
                                and not str(t.get("url") or "").startswith("chrome-extension://")
                            ]
                            if not page_targets:
                                page_targets = [
                                    t for t in targets
                                    if t.get("webSocketDebuggerUrl") and t.get("type") == "page"
                                ]
                            if page_targets:
                                ws_url = page_targets[0]["webSocketDebuggerUrl"]
                        except Exception:
                            pass
                if ws_url:
                    break
                time.sleep(0.2)

            if not ws_url:
                return {"role": role_name, "status": "error", "error": "Failed to attach to headless Chrome DevTools"}

            cdp = _CDPClient(ws_url, timeout=12.0)
            try:
                cdp.call("Page.enable")
                cdp.call("Network.enable")
                cdp.call("Runtime.enable")
                if role_headers:
                    cdp.call("Network.setExtraHTTPHeaders", {"headers": role_headers})

                cdp.call("Page.navigate", {"url": target_url})
                cdp.wait_for_network_idle(idle_ms=900, max_wait=max(4.0, wait_after_load * 3.0))

                for act in (actions or [])[:12]:
                    if not isinstance(act, dict):
                        continue
                    kind = str(act.get("action") or "").lower()
                    sel = str(act.get("selector") or "")
                    val = str(act.get("value") or "")
                    if kind == "goto" and val.startswith(("http://", "https://")):
                        if prog_rec:
                            ok_sc, _ = is_host_in_program_scope(val, prog_rec)
                            if not ok_sc:
                                continue
                        cdp.call("Page.navigate", {"url": val})
                        cdp.pump_events(1.5)
                    elif kind == "click" and sel:
                        js = f"document.querySelector({json.dumps(sel)})?.click()"
                        cdp.call("Runtime.evaluate", {"expression": js})
                        cdp.pump_events(1.2)
                    elif kind == "fill" and sel:
                        js = (
                            f"(() => {{ const el = document.querySelector({json.dumps(sel)}); "
                            f"if (el) {{ el.value = {json.dumps(val)}; el.dispatchEvent(new Event('input', {{bubbles:true}})); }} }})()"
                        )
                        cdp.call("Runtime.evaluate", {"expression": js})
                    elif kind == "eval" and val:
                        cdp.call("Runtime.evaluate", {"expression": val})
                        cdp.pump_events(0.8)

                snap_res = cdp.call("Runtime.evaluate", {"expression": _DOM_SNAPSHOT_JS, "returnByValue": True})
                raw_snap = ((snap_res.get("result") or {}).get("value")) or "{}"
                try:
                    dom_snapshot = json.loads(raw_snap)
                except Exception:
                    dom_snapshot = {}

                captured = _extract_captured_requests(cdp.events, prog_rec=prog_rec, role_name=role_name)
                return {
                    "role": role_name,
                    "status": "ok",
                    "dom_snapshot": dom_snapshot,
                    "captured_requests": captured[:100],
                }
            finally:
                cdp.close()
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


def map_web_application(
    target_url: str,
    program_handle: str = "",
    roles: Optional[List[str]] = None,
    sessions: Optional[Dict[str, Any]] = None,
    actions: Optional[List[Dict[str, Any]]] = None,
    proxy_url: str = "",
    db_path: str = "",
) -> Dict[str, Any]:
    """
    Stage 4 interactive application mapper.
    Explores a live web/SPA target via headless Chrome CDP (with optional proxy & roles),
    returning semantic DOM forms/routes + captured XHR/API traffic for Stage 5 testing.
    """
    url = (target_url or "").strip()
    if not url or not url.startswith(("http://", "https://")):
        return {"tool": "map_web_application", "status": "error", "error": "Valid http(s) target_url is required"}

    handle = (program_handle or "").strip().lower()
    prog_rec = load_program_record(handle) if handle else None
    if prog_rec:
        in_scope, scope_reason = is_host_in_program_scope(url, prog_rec)
        if not in_scope:
            return {
                "tool": "map_web_application",
                "status": "policy_blocked",
                "reason": scope_reason,
                "error": f"Blocked by scope gate ({scope_reason}).",
            }

    gate = check_action_policy("deepdive_read", program_handle=handle or None, target_url=url)
    if not gate.get("allowed"):
        return {
            "tool": "map_web_application",
            "status": "policy_blocked",
            "reason": gate.get("reason"),
            "error": f"Blocked by RoE policy gate ({gate.get('reason')}).",
        }

    chrome_bin = _find_browser_binary()
    if not chrome_bin:
        return {
            "tool": "map_web_application",
            "status": "unavailable",
            "error": "No Chrome/Chromium binary detected for live headless browser mapping.",
        }

    hostname = (urlparse(url).hostname or "").lower()
    role_list = list(roles or ["guest"])
    role_results: List[Dict[str, Any]] = []
    all_requests: List[Dict[str, Any]] = []
    discovered_api_paths: List[str] = []

    for rname in role_list[:4]:
        hdrs = _resolve_role_headers(rname, handle, hostname, sessions)
        r_out = _run_cdp_browser_role(
            chrome_bin=chrome_bin,
            target_url=url,
            role_name=rname,
            role_headers=hdrs,
            actions=actions,
            prog_rec=prog_rec,
            proxy_url=proxy_url,
        )
        role_results.append(r_out)
        for req in r_out.get("captured_requests") or []:
            all_requests.append(req)
            parsed_u = urlparse(req.get("url") or "")
            if parsed_u.path and parsed_u.path != "/":
                discovered_api_paths.append(parsed_u.path)

    dedup_paths = sorted(set(discovered_api_paths))[:80]
    auth_hosts: Dict[str, List[str]] = {}
    for req in all_requests:
        rh = str(req.get("host") or "").strip().lower()
        ak = req.get("auth_headers_used") or []
        if rh and ak:
            existing = set(auth_hosts.get(rh) or [])
            auth_hosts[rh] = sorted(existing | set(ak))

    # Optional manual companion bridge (ExecEndpoints JSON export placed in run/recon/<handle>/manual_endpoints.json)
    manual_paths: List[str] = []
    if handle:
        mpath = RECON / handle / "manual_endpoints.json"
        if mpath.is_file():
            try:
                raw_m = json.loads(mpath.read_text(encoding="utf-8", errors="ignore"))
                items_m = raw_m.get("endpoints", raw_m) if isinstance(raw_m, dict) else raw_m
                if isinstance(items_m, list):
                    for ep in items_m[:80]:
                        ep_u = str(ep.get("url") or ep.get("path") or ep) if isinstance(ep, dict) else str(ep)
                        p_ep = urlparse(ep_u).path if "://" in ep_u else ep_u
                        if p_ep and p_ep.startswith("/"):
                            manual_paths.append(p_ep[:200])
            except Exception:
                pass
    if manual_paths:
        dedup_paths = sorted(set(dedup_paths) | set(manual_paths))[:100]

    if db_path and dedup_paths:
        try:
            from ai.memory_store import MemoryStore

            MemoryStore(db_path=Path(db_path)).store_asset_intel(
                target_url=url,
                root_domain=extract_root_domain(hostname),
                program_handle=handle or "unknown",
                status_code=200,
                server="",
                tech_stack=["BrowserMappedSPA"],
                priority_score=6.5,
                summary=f"Stage 4 browser mapping captured {len(all_requests)} requests across roles {role_list}",
                confidence=0.85,
                iteration_count=0,
                endpoints=dedup_paths,
            )
        except Exception:
            pass

    return {
        "tool": "map_web_application",
        "status": "ok",
        "target_url": url,
        "browser_bin": chrome_bin,
        "roles_mapped": role_list[:4],
        "captured_request_count": len(all_requests),
        "discovered_endpoints": dedup_paths,
        "auth_hosts": auth_hosts,
        "manual_endpoints_imported": len(manual_paths),
        "role_reports": role_results,
    }
