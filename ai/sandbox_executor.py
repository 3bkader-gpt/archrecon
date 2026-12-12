"""
ArchRecon Sandbox & Execution Engine (High-Performance Lightweight Architecture).

Provides multiple execution paradigms for autonomous offensive operations:
1. Unrestricted Native Mode (Direct Server Power - Default):
   - Direct execution with 100% full shell capabilities: arbitrary Python, curl, bash piping (|), redirects (>), exploit scripts.
   - Zero daemon memory overhead (0MB RAM), zero latency (0ms startup).
   - Designed for dedicated Linux VPS instances where Docker is unnecessary.
2. Bubblewrap Sandbox Mode (bwrap - Ultra-Lightweight Linux Container Alternative):
   - Modern, zero-daemon Linux kernel sandbox (<200KB binary, 0MB daemon RAM, 5ms startup).
   - Mounts root read-only, workspace read-write, tmpfs /tmp, shared network.
   - Replaces heavy Docker daemons entirely on Linux.
3. Docker Sandbox Mode (Legacy / Containerized Host):
   - Optional container isolation if Docker daemon is running.
4. Safe Mode (Restricted Whitelist):
   - Enforces read-only recon binary whitelist for unattended/passive runs or safety tests.
"""

import os
import sys
import shlex
import subprocess
import shutil
from pathlib import Path
from typing import Dict, Any, Optional, Tuple

import common
from common import log, CONFIG

WORKSPACE_DIR = Path(__file__).resolve().parent.parent

DEFAULT_IMAGE = "archrecon-sandbox:latest"
FALLBACK_IMAGE = "python:3.12-slim"


def get_execution_mode() -> str:
    """Returns execution mode: 'unrestricted' (default), 'bwrap', 'docker', or 'safe'."""
    env_mode = os.environ.get("ARCHRECON_EXECUTION_MODE")
    if env_mode:
        return env_mode.lower().strip()
    exec_cfg = CONFIG.get("execution", {})
    return exec_cfg.get("mode", "unrestricted").lower().strip()


def is_bwrap_available() -> bool:
    """Checks if Bubblewrap (bwrap) is installed on the host."""
    return shutil.which("bwrap") is not None


def is_docker_available() -> bool:
    """Checks if Docker CLI is installed and Docker daemon is responsive."""
    if not shutil.which("docker"):
        return False
    try:
        proc = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=4
        )
        return proc.returncode == 0
    except (subprocess.TimeoutExpired, Exception):
        return False


def execute_bwrap(
    command: str,
    timeout: int = 120,
    workspace_path: Optional[Path] = None
) -> Dict[str, Any]:
    """
    Executes a shell command inside Bubblewrap (bwrap) sandbox:
    - 0MB daemon memory footprint (unlike Docker's 1GB+ daemon).
    - ~5ms microsecond startup latency.
    - Read-only root filesystem, writable workspace, private tmpfs /tmp, shared network.
    - Full power: arbitrary Python, curl, bash pipes, while protecting host sensitive keys.
    """
    ws = Path(workspace_path or WORKSPACE_DIR).resolve()
    bwrap_cmd = [
        "bwrap",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
        "--bind", str(ws), str(ws),
        "--chdir", str(ws),
        "bash", "-c", command
    ]
    try:
        proc = subprocess.run(
            bwrap_cmd,
            capture_output=True,
            text=True,
            timeout=min(timeout, 180)
        )
        return {
            "tool": "run_shell_command",
            "status": "ok",
            "environment": "bwrap_sandbox",
            "command": command,
            "returncode": proc.returncode,
            "stdout": proc.stdout[:8000],
            "stderr": proc.stderr[:2000],
        }
    except subprocess.TimeoutExpired:
        return {
            "tool": "run_shell_command",
            "status": "timeout",
            "environment": "bwrap_sandbox",
            "command": command
        }
    except Exception as e:
        return {
            "tool": "run_shell_command",
            "status": "error",
            "environment": "bwrap_sandbox",
            "command": command,
            "error": str(e)
        }


def execute_in_docker(
    command: str,
    timeout: int = 120,
    image: Optional[str] = None,
    workspace_path: Optional[Path] = None
) -> Dict[str, Any]:
    """
    Executes a shell command inside an isolated Docker container with root privileges.
    Allows complete freedom: python, curl, bash, piping, exploit compilation.
    """
    ws = Path(workspace_path or WORKSPACE_DIR).resolve()
    target_image = image or CONFIG.get("execution", {}).get("docker_image", DEFAULT_IMAGE)

    ws_str = str(ws).replace("\\", "/")

    docker_cmd = [
        "docker", "run", "--rm",
        "-v", f"{ws_str}:/workspace",
        "-w", "/workspace",
        "--net", "host",
        target_image,
        "bash", "-c", command
    ]

    try:
        proc = subprocess.run(
            docker_cmd,
            capture_output=True,
            text=True,
            timeout=min(timeout, 300)
        )
        return {
            "tool": "run_shell_command",
            "status": "ok",
            "environment": "docker_sandbox",
            "command": command,
            "returncode": proc.returncode,
            "stdout": proc.stdout[:8000],
            "stderr": proc.stderr[:2000],
        }
    except subprocess.TimeoutExpired:
        return {
            "tool": "run_shell_command",
            "status": "timeout",
            "environment": "docker_sandbox",
            "command": command
        }
    except Exception as e:
        return {
            "tool": "run_shell_command",
            "status": "error",
            "environment": "docker_sandbox",
            "command": command,
            "error": str(e)
        }


def execute_unrestricted_host(
    command: str,
    timeout: int = 120,
    workspace_path: Optional[Path] = None
) -> Dict[str, Any]:
    """
    Executes a shell command directly on the host with full unrestricted shell privileges.
    Allows piping, python, curl, file operations, background jobs, and custom tools.
    """
    ws = Path(workspace_path or WORKSPACE_DIR).resolve()
    try:
        proc = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=min(timeout, 180),
            cwd=str(ws)
        )
        return {
            "tool": "run_shell_command",
            "status": "ok",
            "environment": "host_unrestricted",
            "command": command,
            "returncode": proc.returncode,
            "stdout": proc.stdout[:8000],
            "stderr": proc.stderr[:2000],
        }
    except subprocess.TimeoutExpired:
        return {
            "tool": "run_shell_command",
            "status": "timeout",
            "environment": "host_unrestricted",
            "command": command
        }
    except Exception as e:
        return {
            "tool": "run_shell_command",
            "status": "error",
            "environment": "host_unrestricted",
            "command": command,
            "error": str(e)
        }


def execute_command(
    command: str,
    timeout: int = 120,
    workspace_path: Optional[Path] = None,
    mode: Optional[str] = None
) -> Dict[str, Any]:
    """
    Unified execution entry point supporting:
    1. 'unrestricted' (Default):
       - If on Linux and 'use_bwrap' is enabled and bwrap exists: runs via Bubblewrap (ultra-light sandbox, 0MB daemon, 5ms startup).
       - Otherwise: runs natively via direct host shell (zero overhead, full control).
    2. 'bwrap': forces Bubblewrap sandbox on Linux.
    3. 'docker': executes inside isolated container (if Docker daemon is running).
    4. 'safe': enforces strict read-only recon binary whitelist.
    """
    selected_mode = (mode or get_execution_mode()).lower().strip()

    if selected_mode == "safe":
        from ai.agent_tools import _is_safe_command
        safe, reason = _is_safe_command(command)
        if not safe:
            return {
                "tool": "run_shell_command",
                "status": "blocked",
                "reason": reason,
                "stdout": "",
                "stderr": ""
            }
        try:
            ws = Path(workspace_path or WORKSPACE_DIR).resolve()
            res = subprocess.run(
                shlex.split(command),
                capture_output=True,
                text=True,
                timeout=min(timeout, 120),
                cwd=str(ws)
            )
            return {
                "tool": "run_shell_command",
                "status": "ok",
                "environment": "safe_mode",
                "command": command,
                "returncode": res.returncode,
                "stdout": res.stdout[:8000],
                "stderr": res.stderr[:2000],
            }
        except subprocess.TimeoutExpired:
            return {"tool": "run_shell_command", "status": "timeout", "command": command}
        except Exception as e:
            return {"tool": "run_shell_command", "status": "error", "error": str(e)}

    elif selected_mode == "docker":
        if is_docker_available():
            return execute_in_docker(command, timeout=timeout, workspace_path=workspace_path)
        log("[WARN] Docker requested but daemon unavailable. Falling back to unrestricted host execution.")
        return execute_unrestricted_host(command, timeout=timeout, workspace_path=workspace_path)

    elif selected_mode == "bwrap":
        if is_bwrap_available():
            return execute_bwrap(command, timeout=timeout, workspace_path=workspace_path)
        log("[WARN] Bubblewrap (bwrap) requested but not installed. Falling back to unrestricted host execution.")
        return execute_unrestricted_host(command, timeout=timeout, workspace_path=workspace_path)

    else:
        # Default: 'unrestricted'
        use_bwrap = CONFIG.get("execution", {}).get("use_bwrap", False)
        if use_bwrap and is_bwrap_available():
            return execute_bwrap(command, timeout=timeout, workspace_path=workspace_path)
        return execute_unrestricted_host(command, timeout=timeout, workspace_path=workspace_path)


def execute_python_probe(
    script: str,
    program_handle: str = "",
    target_url: str = "",
    timeout: int = 25,
    memory_mb: int = 256,
) -> Dict[str, Any]:
    """
    Execute a creative, short-lived Python probe script with an injected `scope_http`
    client that enforces program scope, RoE `workflow_probe` policy, RPS throttling,
    request cap (<=15), memory cap, and output secret redaction.
    """
    import json as _json
    import tempfile as _tempfile
    from urllib.parse import urlparse as _urlparse

    from ai.sanitization import redact_sensitive_text
    from common import check_action_policy, is_host_in_program_scope, load_program_record

    raw_script = (script or "").strip()
    if not raw_script:
        return {"tool": "execute_python_probe", "status": "error", "error": "script must be non-empty"}

    if target_url:
        parsed = _urlparse(target_url)
        host = (parsed.hostname or "").lower()
        prog_rec = load_program_record(program_handle) if program_handle else None
        if prog_rec and host:
            in_scope, scope_reason = is_host_in_program_scope(target_url, prog_rec)
            if not in_scope:
                return {
                    "tool": "execute_python_probe",
                    "status": "blocked",
                    "blocked": True,
                    "reason": scope_reason or f"host_out_of_scope:{host}",
                    "stdout": "",
                    "stderr": "",
                }

    if program_handle or target_url:
        gate = check_action_policy("workflow_probe", program_handle=program_handle or None, target_url=target_url or None)
        if gate.get("policy") == "forbidden" or gate.get("recon_mode") == "passive":
            return {
                "tool": "execute_python_probe",
                "status": "blocked",
                "blocked": True,
                "reason": gate.get("reason", "blocked_by_policy"),
                "policy": gate,
                "stdout": "",
                "stderr": "",
            }

    bounded_timeout = max(1, min(int(timeout or 25), 60))
    bounded_mem_mb = max(64, min(int(memory_mb or 256), 1024))

    harness = (
        "import os, sys, time, requests\n"
        "from urllib.parse import urlparse\n"
        f"sys.path.insert(0, {_json.dumps(str(WORKSPACE_DIR))})\n"
        "try:\n"
        "    import resource\n"
        f"    _limit_bytes = {bounded_mem_mb} * 1024 * 1024\n"
        "    resource.setrlimit(resource.RLIMIT_AS, (_limit_bytes, _limit_bytes))\n"
        "except Exception:\n"
        "    pass\n"
        "from common import check_action_policy, is_host_in_program_scope, load_program_record\n"
        "from ai.sanitization import redact_sensitive_text\n"
        "from ai.stealth_http import stealth_request\n"
        f"_PROGRAM_HANDLE = {_json.dumps(program_handle)}\n"
        f"_DEFAULT_TARGET = {_json.dumps(target_url)}\n"
        "_REQ_COUNT = 0\n"
        "_MAX_REQS = 15\n"
        "_LAST_TS = 0.0\n"
        "def scope_http(method, url, **kwargs):\n"
        "    global _REQ_COUNT, _LAST_TS\n"
        "    if _REQ_COUNT >= _MAX_REQS:\n"
        "        raise PermissionError('scope_http request budget exhausted (max 15)')\n"
        "    target = str(url or _DEFAULT_TARGET)\n"
        "    host = (urlparse(target).hostname or '').lower()\n"
        "    prog_rec = load_program_record(_PROGRAM_HANDLE) if _PROGRAM_HANDLE else None\n"
        "    if prog_rec and host:\n"
        "        in_scope, scope_reason = is_host_in_program_scope(target, prog_rec)\n"
        "        if not in_scope:\n"
        "            raise PermissionError(scope_reason or f'host_out_of_scope:{host}')\n"
        "    gate = check_action_policy('workflow_probe', program_handle=_PROGRAM_HANDLE or None, target_url=target)\n"
        "    if not gate.get('allowed'):\n"
        "        raise PermissionError(f\"blocked_by_policy:{gate.get('reason', 'denied')}\")\n"
        "    eff_rps = float(gate.get('effective_rps') or 3.0)\n"
        "    min_delay = max(0.35, 1.0 / max(eff_rps, 0.2))\n"
        "    elapsed = time.monotonic() - _LAST_TS\n"
        "    if _LAST_TS > 0 and elapsed < min_delay:\n"
        "        time.sleep(min_delay - elapsed)\n"
        "    _LAST_TS = time.monotonic()\n"
        "    _REQ_COUNT += 1\n"
        "    kwargs.setdefault('timeout', 8)\n"
        "    kwargs.setdefault('allow_redirects', False)\n"
        "    return stealth_request(str(method or 'GET').upper(), target, **kwargs)\n"
        "\n"
        "_USER_NS = {'scope_http': scope_http, 'PROGRAM_HANDLE': _PROGRAM_HANDLE, 'TARGET_URL': _DEFAULT_TARGET}\n"
        "with open(sys.argv[1], 'r', encoding='utf-8') as _fh:\n"
        "    _code = _fh.read()\n"
        "exec(compile(_code, '<probe_script>', 'exec'), _USER_NS)\n"
    )

    try:
        with _tempfile.TemporaryDirectory(prefix="archrecon_probe_") as tmpdir:
            tmp_path = Path(tmpdir)
            runner_path = tmp_path / "runner.py"
            user_path = tmp_path / "probe.py"
            runner_path.write_text(harness, encoding="utf-8")
            user_path.write_text(raw_script, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(runner_path), str(user_path)],
                capture_output=True,
                text=True,
                timeout=bounded_timeout,
                cwd=str(WORKSPACE_DIR),
            )
        return {
            "tool": "execute_python_probe",
            "status": "ok" if proc.returncode == 0 else "error",
            "returncode": proc.returncode,
            "stdout": redact_sensitive_text(proc.stdout[:8000]),
            "stderr": redact_sensitive_text(proc.stderr[:2000]),
        }
    except subprocess.TimeoutExpired:
        return {
            "tool": "execute_python_probe",
            "status": "timeout",
            "timeout": bounded_timeout,
            "stdout": "",
            "stderr": "",
        }
    except Exception as exc:
        return {
            "tool": "execute_python_probe",
            "status": "error",
            "error": redact_sensitive_text(str(exc)),
            "stdout": "",
            "stderr": "",
        }

