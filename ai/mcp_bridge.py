"""
ArchRecon Dynamic MCP (Model Context Protocol) Bridge (Phase 15).

Allows AgentBrain & dispatch_tool to dynamically discover and invoke tools from
any configured MCP server (Burp Suite MCP, Playwright MCP, nuclei-mcp, etc.)
over either `stdio` or HTTP JSON-RPC 2.0 without modifying agent_tools.py per tool.

Safety & Sanitization:
  - Blocks out-of-scope URLs and `forbidden` programs when program_handle/url args appear.
  - Redacts exposed secrets in returned MCP tool outputs via `redact_sensitive_text`.
  - Flags indirect prompt injection markers via `detect_prompt_injection`.
"""

from __future__ import annotations

import atexit
import json
import os
import queue
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ai.sanitization import detect_prompt_injection, redact_sensitive_text
from common import CONFIG_DIR, check_action_policy, is_host_in_program_scope, load_program_record

DEFAULT_MCP_CONFIG_PATH = CONFIG_DIR / "mcp_servers.json"


def _load_mcp_config(config_path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    env_raw = os.environ.get("ARCHRECON_MCP_SERVERS", "").strip()
    if env_raw:
        try:
            parsed = json.loads(env_raw)
            if isinstance(parsed, dict):
                return parsed.get("mcpServers", parsed)
        except Exception:
            pass

    cfg_file = Path(config_path or DEFAULT_MCP_CONFIG_PATH)
    if not cfg_file.exists():
        return {}
    try:
        data = json.loads(cfg_file.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data.get("mcpServers", data)
    except Exception:
        pass
    return {}


_URL_EXTRACT_RE = re.compile(r"(?:https?|wss?)://[^\s\"'<>`]+", re.I)
_HOST_LIKE_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?$", re.I)
_HOST_KEYS = frozenset({
    "url", "target", "target_url", "base_url", "endpoint", "uri",
    "host", "hostname", "domain", "domains", "origin", "authority",
    "pattern", "match", "server", "sni", "target_host", "base_domain",
})


def _extract_url_candidates(arguments: Dict[str, Any]) -> List[str]:
    """Recursively extract all URLs and host-like targets from nested MCP arguments."""
    urls: List[str] = []
    seen = set()

    def _add(val: str) -> None:
        if val not in seen:
            seen.add(val)
            urls.append(val)

    def _walk(node: Any, key_hint: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                _walk(v, str(k).lower())
        elif isinstance(node, (list, tuple)):
            for item in node:
                _walk(item, key_hint)
        elif isinstance(node, str):
            text = node.strip()
            if not text:
                return
            for m in _URL_EXTRACT_RE.findall(text):
                _add(m)
            if key_hint in _HOST_KEYS and not text.startswith(("http://", "https://", "ws://", "wss://")):
                candidate = text.lstrip("*.").split("/", 1)[0]
                if _HOST_LIKE_RE.match(candidate):
                    _add(f"https://{candidate}")

    _walk(arguments)
    return urls


def _sanitize_mcp_result(raw: Any) -> Dict[str, Any]:
    text_dump = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False, default=str)
    redacted = redact_sensitive_text(text_dump)
    is_inj, pattern = detect_prompt_injection(redacted)
    if isinstance(raw, dict):
        try:
            out = json.loads(redacted)
        except Exception:
            out = {"raw": redacted[:4000]}
    else:
        out = {"content": redacted[:4000]}
    if is_inj:
        out["_prompt_injection_warning"] = f"Suspicious directive pattern in external MCP output: {pattern}"
    return out


class MCPClientSession:
    """Lightweight JSON-RPC 2.0 MCP transport over stdio or Streamable-HTTP."""

    def __init__(self, name: str, cfg: Dict[str, Any]) -> None:
        self.name = name
        self.cfg = cfg
        self.transport = str(cfg.get("transport") or ("http" if cfg.get("url") else "stdio")).lower()
        self.timeout = float(cfg.get("timeout", 25))
        self._req_id = 0
        self._lock = threading.Lock()
        self._session_id: Optional[str] = None
        self._proc: Optional[subprocess.Popen] = None
        self._out_q: Optional["queue.Queue[Optional[str]]"] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._initialized = False

    def _next_id(self) -> int:
        self._req_id += 1
        return self._req_id

    def _http_rpc(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = str(self.cfg.get("url") or "").strip()
        if not url:
            raise RuntimeError(f"MCP server '{self.name}' missing 'url'")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if isinstance(self.cfg.get("headers"), dict):
            headers.update({str(k): str(v) for k, v in self.cfg["headers"].items()})
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id

        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            sid = resp.headers.get("Mcp-Session-Id")
            if sid:
                self._session_id = sid
            raw_bytes = resp.read()
            body = raw_bytes.decode("utf-8", errors="replace").strip()

        if not body:
            return {}
        if body.startswith("data:") or "\ndata:" in body:
            for line in reversed(body.splitlines()):
                line = line.strip()
                if line.startswith("data:"):
                    chunk = line[5:].strip()
                    if chunk and chunk != "[DONE]":
                        try:
                            return json.loads(chunk)
                        except Exception:
                            continue
        return json.loads(body)

    def close(self) -> None:
        """Terminate any live stdio subprocess and close pipes cleanly."""
        proc = self._proc
        self._proc = None
        self._initialized = False
        self._out_q = None
        if proc is not None:
            for stream_name in ("stdin", "stdout"):
                stream = getattr(proc, stream_name, None)
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def _ensure_stdio_started(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        self.close()

        cmd_raw = self.cfg.get("command")
        args = [str(a) for a in (self.cfg.get("args") or [])]
        if not cmd_raw:
            raise RuntimeError(f"MCP server '{self.name}' missing 'command'")
        cmd = [str(cmd_raw)] + args
        if not shutil.which(cmd[0]) and not Path(cmd[0]).exists():
            raise FileNotFoundError(f"MCP binary not found: {cmd[0]}")

        env = os.environ.copy()
        if isinstance(self.cfg.get("env"), dict):
            env.update({str(k): str(v) for k, v in self.cfg["env"].items()})

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=env,
        )
        out_q: "queue.Queue[Optional[str]]" = queue.Queue()

        def _reader() -> None:
            try:
                assert proc.stdout is not None
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    out_q.put(line)
            except Exception:
                pass
            finally:
                out_q.put(None)

        t = threading.Thread(target=_reader, daemon=True)
        t.start()
        self._proc = proc
        self._out_q = out_q
        self._reader_thread = t
        self._initialized = False

        init_id = self._next_id()
        init_req = {
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "archrecon", "version": "1.0.0"},
            },
        }
        notif_req = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        resp = self._stdio_exchange(init_req, expect_id=init_id)
        if "error" in resp:
            self.close()
            raise RuntimeError(f"MCP initialize failed: {resp['error']}")
        assert self._proc is not None and self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(notif_req) + "\n")
        self._proc.stdin.flush()
        self._initialized = True

    def _stdio_exchange(self, req: Dict[str, Any], expect_id: int) -> Dict[str, Any]:
        assert self._proc is not None and self._proc.stdin is not None and self._out_q is not None
        self._proc.stdin.write(json.dumps(req) + "\n")
        self._proc.stdin.flush()

        deadline = time.monotonic() + self.timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"MCP stdio timeout waiting for response id={expect_id} from '{self.name}'")
            try:
                raw_line = self._out_q.get(timeout=rem)
            except queue.Empty as exc:
                raise TimeoutError(f"MCP stdio timeout waiting for response id={expect_id} from '{self.name}'") from exc

            if raw_line is None:
                rc = self._proc.poll()
                raise RuntimeError(f"MCP server '{self.name}' closed stdout unexpectedly (rc={rc})")

            s = raw_line.strip()
            if not s.startswith("{"):
                continue
            try:
                msg = json.loads(s)
            except Exception:
                continue
            if msg.get("id") == expect_id:
                return msg

    def _stdio_rpc_call(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        for attempt in range(2):
            self._ensure_stdio_started()
            req_id = self._next_id()
            req = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
            try:
                return self._stdio_exchange(req, expect_id=req_id)
            except Exception:
                self.close()
                if attempt == 1:
                    raise
        return {}

    def list_tools(self) -> List[Dict[str, Any]]:
        init_req = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "archrecon", "version": "1.0.0"},
            },
        }
        notif_req = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        list_id = self._next_id()
        list_req = {"jsonrpc": "2.0", "id": list_id, "method": "tools/list", "params": {}}

        with self._lock:
            if self.transport in ("http", "sse", "streamable_http"):
                self._http_rpc(init_req)
                try:
                    self._http_rpc(notif_req)
                except Exception:
                    pass
                resp = self._http_rpc(list_req)
                return list((resp.get("result") or {}).get("tools") or [])

            resp = self._stdio_rpc_call("tools/list", {})
            return list((resp.get("result") or {}).get("tools") or [])

    def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        init_req = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "archrecon", "version": "1.0.0"},
            },
        }
        call_id = self._next_id()
        call_req = {
            "jsonrpc": "2.0",
            "id": call_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments or {}},
        }

        with self._lock:
            if self.transport in ("http", "sse", "streamable_http"):
                if not self._session_id:
                    self._http_rpc(init_req)
                resp = self._http_rpc(call_req)
                if "error" in resp:
                    raise RuntimeError(str(resp["error"]))
                return resp.get("result") or {}

            resp = self._stdio_rpc_call("tools/call", {"name": tool_name, "arguments": arguments or {}})
            if "error" in resp:
                raise RuntimeError(str(resp["error"]))
            return resp.get("result") or {}

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class MCPBridge:
    """Discovers enabled MCP server tools and exposes them as ArchRecon OpenAI schemas."""

    def __init__(self, config_path: Optional[Path] = None, cache_ttl: int = 300) -> None:
        self.config_path = config_path
        self.cache_ttl = cache_ttl
        self._last_refresh = 0.0
        self._tools_cache: Dict[str, Tuple[str, str, Dict[str, Any]]] = {}
        self._sessions: Dict[str, MCPClientSession] = {}

    def reload_config(self) -> None:
        self._last_refresh = 0.0
        self._tools_cache.clear()
        for sess in self._sessions.values():
            try:
                sess.close()
            except Exception:
                pass
        self._sessions.clear()

    def discover_tools(self, force_refresh: bool = False) -> Dict[str, Dict[str, Any]]:
        now = time.monotonic()
        if not force_refresh and self._tools_cache and (now - self._last_refresh) < self.cache_ttl:
            return {name: meta[2] for name, meta in self._tools_cache.items()}

        cfg = _load_mcp_config(self.config_path)
        discovered: Dict[str, Tuple[str, str, Dict[str, Any]]] = {}
        for server_name, scfg in cfg.items():
            if not isinstance(scfg, dict) or not scfg.get("enabled", False):
                continue
            session = self._sessions.get(server_name) or MCPClientSession(server_name, scfg)
            self._sessions[server_name] = session
            try:
                tools = session.list_tools()
            except Exception:
                continue
            for t in tools:
                if not isinstance(t, dict) or not t.get("name"):
                    continue
                orig_name = str(t["name"])
                ns_name = f"mcp__{server_name}__{orig_name}"
                schema = {
                    "name": ns_name,
                    "description": f"[MCP:{server_name}] {t.get('description') or orig_name}",
                    "parameters": t.get("inputSchema") or {"type": "object", "properties": {}},
                }
                discovered[ns_name] = (server_name, orig_name, schema)

        self._tools_cache = discovered
        self._last_refresh = now
        return {name: meta[2] for name, meta in self._tools_cache.items()}

    def get_tool_schemas(self) -> List[Dict[str, Any]]:
        return list(self.discover_tools().values())

    def has_tool(self, namespaced_name: str) -> bool:
        self.discover_tools()
        return namespaced_name in self._tools_cache

    def call_tool(
        self,
        namespaced_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        program_handle: str = "",
    ) -> Dict[str, Any]:
        self.discover_tools()
        if namespaced_name not in self._tools_cache:
            return {
                "tool": namespaced_name,
                "status": "unknown_tool",
                "error": f"MCP tool '{namespaced_name}' is not discovered or server disabled.",
            }

        args = dict(arguments or {})
        handle = str(program_handle or args.get("program_handle") or "").strip().lower()
        urls = _extract_url_candidates(args)

        if handle:
            prog_rec = load_program_record(handle)
            for u in urls:
                if prog_rec:
                    in_scope, reason = is_host_in_program_scope(u, prog_rec)
                    if not in_scope:
                        return {
                            "tool": namespaced_name,
                            "status": "policy_blocked",
                            "reason": reason,
                            "error": f"Blocked by scope gate ({reason}).",
                        }
            gate = check_action_policy("deepdive_read", program_handle=handle, target_url=urls[0] if urls else None)
            if not gate.get("allowed"):
                return {
                    "tool": namespaced_name,
                    "status": "policy_blocked",
                    "reason": gate.get("reason"),
                    "error": f"Blocked by RoE policy gate ({gate.get('reason')}).",
                }

        server_name, orig_name, _schema = self._tools_cache[namespaced_name]
        session = self._sessions.get(server_name)
        if session is None:
            return {"tool": namespaced_name, "status": "error", "error": f"No active session for MCP server '{server_name}'"}

        try:
            raw_res = session.call_tool(orig_name, args)
            sanitized = _sanitize_mcp_result(raw_res)
            return {
                "tool": namespaced_name,
                "mcp_server": server_name,
                "mcp_tool": orig_name,
                "status": "ok",
                "result": sanitized,
            }
        except Exception as exc:
            return {
                "tool": namespaced_name,
                "mcp_server": server_name,
                "mcp_tool": orig_name,
                "status": "error",
                "error": redact_sensitive_text(str(exc))[:300],
            }


_DEFAULT_BRIDGE: Optional[MCPBridge] = None
_ATEXIT_REGISTERED = False


def get_mcp_bridge() -> MCPBridge:
    global _DEFAULT_BRIDGE, _ATEXIT_REGISTERED
    if _DEFAULT_BRIDGE is None:
        _DEFAULT_BRIDGE = MCPBridge()
        if not _ATEXIT_REGISTERED:
            atexit.register(_DEFAULT_BRIDGE.reload_config)
            _ATEXIT_REGISTERED = True
    return _DEFAULT_BRIDGE
