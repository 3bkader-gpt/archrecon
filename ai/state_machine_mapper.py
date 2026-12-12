"""
ArchRecon Arbitrary State-Machine & Workflow Execution Engine (Phase 14).

Executes LLM-composed multi-step HTTP workflows strictly bounded by:
  - RoE Policy Gate (`check_action_policy('workflow_probe', ...)`):
      - `forbidden` / `passive`: strictly blocked
      - `restricted`: dry-run plan only (unless `ARCHRECON_ALLOW_RESTRICTED_WORKFLOW=1`)
      - `unknown` (`probe`) & `allowed` (`full`): live execution
  - Per-step `is_host_in_program_scope` check (prevents SSRF/pivot drift off-scope)
  - Conservative rate limiting: `max(0.5, 1.0 / effective_rps)` delay between sequential hops
  - Hard request cap: `<= 15` total HTTP requests per workflow run
  - `WorkflowState` variable extraction (dot-path JSON, headers, regex) & `{{var}}` substitution
  - Conditional step branching (`when`)
  - Synchronized `parallel_burst` (<= 8 concurrent requests at `threading.Barrier`) for TOCTOU / race probes
  - Cross-session identity swapping (`session_a`, `session_b`, or custom named sessions from `AUTH_SESSIONS`)
  - Structural SimHash & length/status differential comparison + automatic secret redaction
"""

from __future__ import annotations

import copy
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

from ai.stealth_http import stealth_request

from ai.oracle_verifier import _parse_html_skeleton, simhash, similarity
from ai.sanitization import redact_sensitive_text
from common import (
    AUTH_SESSIONS,
    auth_for,
    check_action_policy,
    is_host_in_program_scope,
    load_program_record,
)

MAX_WORKFLOW_REQUESTS = 15
MAX_PARALLEL_BURST = 8

_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.\-]+)\s*\}\}")
_BRACKET_INDEX_RE = re.compile(r"^([a-zA-Z0-9_-]+)\[(\d+)\]$")


class WorkflowState:
    """Mutable key-value context passed across steps of a state-machine probe."""

    def __init__(self, initial: Optional[Dict[str, Any]] = None) -> None:
        self.vars: Dict[str, Any] = dict(initial or {})
        self.last_status: Optional[int] = None
        self.last_body: str = ""
        self.last_headers: Dict[str, str] = {}

    def render(self, value: Any) -> Any:
        if isinstance(value, str):
            def _sub(match: re.Match) -> str:
                key = match.group(1)
                if key in self.vars and self.vars[key] is not None:
                    return str(self.vars[key])
                return match.group(0)

            return _VAR_RE.sub(_sub, value)
        if isinstance(value, list):
            return [self.render(v) for v in value]
        if isinstance(value, dict):
            return {self.render(k) if isinstance(k, str) else k: self.render(v) for k, v in value.items()}
        return value

    def extract_from_response(
        self,
        extract_spec: Dict[str, str],
        body_text: str,
        headers: Dict[str, str],
    ) -> Dict[str, Any]:
        captured: Dict[str, Any] = {}
        if not extract_spec:
            return captured

        parsed_json: Any = None
        json_tried = False

        for var_name, expr in extract_spec.items():
            if not isinstance(expr, str):
                continue
            expr_s = expr.strip()
            val: Any = None

            if expr_s.lower().startswith("header:"):
                hkey = expr_s.split(":", 1)[1].strip().lower()
                val = {k.lower(): v for k, v in headers.items()}.get(hkey)
            elif expr_s.lower().startswith("regex:"):
                pattern = expr_s.split(":", 1)[1]
                try:
                    m = re.search(pattern, body_text or "")
                    if m:
                        val = m.group(1) if m.groups() else m.group(0)
                except re.error:
                    val = None
            else:
                if not json_tried:
                    json_tried = True
                    try:
                        parsed_json = json.loads(body_text or "")
                    except Exception:
                        parsed_json = None
                if parsed_json is not None:
                    val = _resolve_dot_path(parsed_json, expr_s)

            if val is not None:
                self.vars[var_name] = val
                captured[var_name] = redact_sensitive_text(str(val))[:120]
        return captured


def _resolve_dot_path(obj: Any, path: str) -> Any:
    """Resolve `data.items[0].id` or `$.user.token` against JSON dict/list."""
    cleaned = path.lstrip("$").lstrip(".")
    if not cleaned:
        return obj
    cur = obj
    for part in cleaned.split("."):
        if cur is None:
            return None
        m = _BRACKET_INDEX_RE.match(part)
        if m:
            key, idx = m.group(1), int(m.group(2))
            if isinstance(cur, dict):
                cur = cur.get(key)
            else:
                return None
            if isinstance(cur, list) and 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        elif part.isdigit() and isinstance(cur, list):
            idx = int(part)
            cur = cur[idx] if 0 <= idx < len(cur) else None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _resolve_session_headers(
    session_name: Optional[str],
    program_handle: str,
    hostname: str,
    custom_sessions: Optional[Dict[str, Dict[str, Any]]],
) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    if custom_sessions and session_name and isinstance(custom_sessions.get(session_name), dict):
        sess = custom_sessions[session_name]
        if sess.get("cookies"):
            headers["Cookie"] = str(sess["cookies"])
        if isinstance(sess.get("headers"), dict):
            headers.update({str(k): str(v) for k, v in sess["headers"].items()})
        elif all(isinstance(v, str) for v in sess.values()) and "cookies" not in sess:
            headers.update({str(k): str(v) for k, v in sess.items()})
        return headers

    if session_name:
        for candidate_key in (
            f"{program_handle}:{session_name}",
            f"{program_handle}_{session_name}",
            session_name,
        ):
            if candidate_key in AUTH_SESSIONS and isinstance(AUTH_SESSIONS[candidate_key], dict):
                sess = AUTH_SESSIONS[candidate_key]
                if sess.get("cookies"):
                    headers["Cookie"] = str(sess["cookies"])
                if isinstance(sess.get("headers"), dict):
                    headers.update({str(k): str(v) for k, v in sess["headers"].items()})
                return headers
        base_entry = AUTH_SESSIONS.get(program_handle) or AUTH_SESSIONS.get(hostname)
        if isinstance(base_entry, dict) and isinstance(base_entry.get(session_name), dict):
            sess = base_entry[session_name]
            if sess.get("cookies"):
                headers["Cookie"] = str(sess["cookies"])
            if isinstance(sess.get("headers"), dict):
                headers.update({str(k): str(v) for k, v in sess["headers"].items()})
            return headers

    return auth_for(program_handle, hostname) if (program_handle or hostname) else {}


def _condition_met(when: Any, state: WorkflowState) -> Tuple[bool, str]:
    """Evaluate optional step `when` condition against current WorkflowState."""
    if not when:
        return True, "unconditional"
    if isinstance(when, dict):
        if "status_eq" in when and state.last_status != int(when["status_eq"]):
            return False, f"last_status={state.last_status}!= {when['status_eq']}"
        if "status_in" in when:
            allowed_codes = [int(x) for x in (when["status_in"] or [])]
            if state.last_status not in allowed_codes:
                return False, f"last_status={state.last_status} not in {allowed_codes}"
        if "var_exists" in when:
            vname = str(when["var_exists"])
            if not state.vars.get(vname):
                return False, f"missing_var:{vname}"
        if "var_equals" in when and isinstance(when["var_equals"], dict):
            for k, expected in when["var_equals"].items():
                if str(state.vars.get(k, "")) != str(expected):
                    return False, f"var_{k}!={expected}"
        if "body_contains" in when:
            needle = str(when["body_contains"])
            if needle not in (state.last_body or ""):
                return False, f"body_missing:{needle[:30]}"
        return True, "matched"
    return True, "unconditional"


def _compute_response_simhash(body_text: str) -> int:
    tags, text, _title = _parse_html_skeleton(body_text or "")
    if tags:
        tokens = [f"{tags[i]}->{tags[i+1]}" for i in range(len(tags) - 1)] or tags
    else:
        words = re.findall(r"[a-zA-Z0-9_]+", (text or body_text or "")[:4000])
        tokens = [f"{words[i]}:{words[i+1]}" for i in range(len(words) - 1)] or words
    return simhash(tokens[:400])


def _send_single_request(
    method: str,
    url: str,
    headers: Dict[str, str],
    params: Optional[Dict[str, Any]],
    json_body: Any,
    raw_body: Any,
    timeout: float,
) -> Dict[str, Any]:
    kwargs: Dict[str, Any] = {
        "headers": headers,
        "params": params,
        "timeout": timeout,
        "allow_redirects": False,
    }
    if json_body is not None:
        kwargs["json"] = json_body
    elif raw_body is not None:
        kwargs["data"] = raw_body
    resp = stealth_request(method, url, requests_fn=requests.request, jitter=False, **kwargs)
    body_text = resp.text if isinstance(getattr(resp, "text", None), str) else ""
    resp_headers = {str(k): str(v) for k, v in (getattr(resp, "headers", None) or {}).items()}
    sh = _compute_response_simhash(body_text)
    return {
        "status": int(getattr(resp, "status_code", 0) or 0),
        "length": len(getattr(resp, "content", None) or body_text.encode("utf-8", "ignore")),
        "headers": resp_headers,
        "body": body_text,
        "body_preview": redact_sensitive_text(body_text[:400]),
        "simhash": sh,
    }


def _build_dry_run_graph(
    base_url: str,
    program_handle: str,
    steps: List[Dict[str, Any]],
    policy: Dict[str, Any],
) -> Dict[str, Any]:
    nodes: List[Dict[str, Any]] = []
    for idx, step in enumerate(steps):
        raw_url = str(step.get("url") or step.get("path") or "/")
        resolved = urljoin(base_url.rstrip("/") + "/", raw_url.lstrip("/")) if not raw_url.startswith("http") else raw_url
        nodes.append(
            {
                "step_index": idx,
                "name": step.get("name") or f"step_{idx}",
                "method": str(step.get("method") or "GET").upper(),
                "url": resolved,
                "session": step.get("session") or "default",
                "parallel_burst": min(MAX_PARALLEL_BURST, int(step.get("parallel_burst") or 1)),
                "when": step.get("when"),
                "extract": list((step.get("extract") or {}).keys()),
                "compare_with": step.get("compare_with"),
            }
        )
    return {
        "ok": True,
        "dry_run": True,
        "live_executed": False,
        "program_handle": program_handle,
        "base_url": base_url,
        "policy": policy,
        "reason": policy.get("reason", "dry_run_only"),
        "planned_steps": nodes,
        "total_planned_requests": sum(n["parallel_burst"] for n in nodes),
    }


def run_workflow_sequence(
    base_url: str,
    steps: List[Dict[str, Any]],
    program_handle: str = "",
    initial_vars: Optional[Dict[str, Any]] = None,
    sessions: Optional[Dict[str, Dict[str, Any]]] = None,
    max_requests: int = MAX_WORKFLOW_REQUESTS,
    dry_run: bool = False,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """
    Execute an arbitrary multi-step state-machine workflow sequence against an authorized target.
    """
    base_url = (base_url or "").strip()
    if not base_url or not isinstance(steps, list) or not steps:
        return {"ok": False, "error": "base_url and non-empty steps list are required", "results": []}

    parsed_base = urlparse(base_url)
    base_host = (parsed_base.hostname or "").lower()
    prog_rec = load_program_record(program_handle) if program_handle else None
    if prog_rec and base_host:
        in_scope, scope_reason = is_host_in_program_scope(base_url, prog_rec)
        if not in_scope:
            return {
                "ok": False,
                "blocked": True,
                "reason": scope_reason or f"host_out_of_scope:{base_host}",
                "program_handle": program_handle,
                "results": [],
            }

    gate = check_action_policy("workflow_probe", program_handle=program_handle or None, target_url=base_url)
    if gate.get("policy") == "forbidden" or gate.get("recon_mode") == "passive":
        return {
            "ok": False,
            "blocked": True,
            "reason": gate.get("reason", "blocked_by_policy"),
            "policy": gate,
            "results": [],
        }

    if dry_run or not gate.get("allowed"):
        return _build_dry_run_graph(base_url=base_url, program_handle=program_handle, steps=steps, policy=gate)

    request_budget = max(1, min(MAX_WORKFLOW_REQUESTS, int(max_requests or MAX_WORKFLOW_REQUESTS)))
    eff_rps = float(gate.get("effective_rps") or 3.0)
    min_delay = max(0.5, 1.0 / max(eff_rps, 0.2))

    state = WorkflowState(initial=initial_vars)
    step_results: List[Dict[str, Any]] = []
    step_by_name: Dict[str, Dict[str, Any]] = {}
    requests_sent = 0
    anomalies: List[Dict[str, Any]] = []

    for idx, raw_step in enumerate(steps):
        if requests_sent >= request_budget:
            step_results.append(
                {"step_index": idx, "name": raw_step.get("name") or f"step_{idx}", "skipped": True, "reason": "budget_exhausted"}
            )
            break

        step_name = str(raw_step.get("name") or f"step_{idx}")
        cond_ok, cond_reason = _condition_met(raw_step.get("when"), state)
        if not cond_ok:
            step_results.append(
                {"step_index": idx, "name": step_name, "skipped": True, "reason": f"condition_unmet:{cond_reason}"}
            )
            continue

        rendered_step = state.render(copy.deepcopy(raw_step))
        method = str(rendered_step.get("method") or "GET").upper()
        raw_target = str(rendered_step.get("url") or rendered_step.get("path") or "/")
        target_url = (
            raw_target
            if raw_target.startswith("http://") or raw_target.startswith("https://")
            else urljoin(base_url.rstrip("/") + "/", raw_target.lstrip("/"))
        )

        target_host = (urlparse(target_url).hostname or "").lower()
        if prog_rec and target_host:
            in_scope, scope_reason = is_host_in_program_scope(target_url, prog_rec)
            if not in_scope:
                return {
                    "ok": False,
                    "blocked": True,
                    "reason": scope_reason or f"step_host_out_of_scope:{target_host}",
                    "step_name": step_name,
                    "requests_sent": requests_sent,
                    "results": step_results,
                }

        sess_headers = _resolve_session_headers(
            rendered_step.get("session"),
            program_handle=program_handle,
            hostname=target_host,
            custom_sessions=sessions,
        )
        req_headers = {"User-Agent": "ArchRecon-WorkflowProbe/1.0"}
        req_headers.update(sess_headers)
        if isinstance(rendered_step.get("headers"), dict):
            req_headers.update({str(k): str(v) for k, v in rendered_step["headers"].items()})

        params = rendered_step.get("params") if isinstance(rendered_step.get("params"), dict) else None
        json_body = rendered_step.get("json") if "json" in rendered_step else rendered_step.get("body_json")
        raw_body = rendered_step.get("data") if "data" in rendered_step else rendered_step.get("body")

        burst = max(1, min(MAX_PARALLEL_BURST, int(rendered_step.get("parallel_burst") or 1)))
        remaining = request_budget - requests_sent
        if burst > remaining:
            burst = remaining

        if requests_sent > 0:
            time.sleep(min_delay)

        if burst == 1:
            try:
                res = _send_single_request(method, target_url, req_headers, params, json_body, raw_body, timeout)
            except Exception as exc:
                step_results.append(
                    {"step_index": idx, "name": step_name, "method": method, "url": target_url, "error": str(exc)[:180]}
                )
                requests_sent += 1
                continue
            requests_sent += 1
            captured = state.extract_from_response(rendered_step.get("extract") or {}, res["body"], res["headers"])
            state.last_status = res["status"]
            state.last_body = res["body"]
            state.last_headers = res["headers"]

            entry = {
                "step_index": idx,
                "name": step_name,
                "method": method,
                "url": target_url,
                "session": rendered_step.get("session") or "default",
                "status": res["status"],
                "length": res["length"],
                "simhash": res["simhash"],
                "body_preview": res["body_preview"],
                "captured_vars": captured,
            }

            compare_ref = rendered_step.get("compare_with")
            if compare_ref and compare_ref in step_by_name:
                ref = step_by_name[compare_ref]
                sim = similarity(int(res["simhash"]), int(ref["simhash"]))
                diff = {
                    "compared_to": compare_ref,
                    "similarity": round(sim, 4),
                    "status_pair": [ref["status"], res["status"]],
                    "length_delta": res["length"] - ref["length"],
                }
                entry["diff"] = diff
                if res["status"] in (200, 201, 204) and ref["status"] in (200, 201) and sim >= 0.85:
                    anomalies.append(
                        {
                            "type": "cross_session_or_state_similarity",
                            "step": step_name,
                            "compared_to": compare_ref,
                            "similarity": round(sim, 4),
                            "status": res["status"],
                        }
                    )

            step_by_name[step_name] = entry
            step_results.append(entry)
        else:
            barrier = threading.Barrier(burst)
            burst_results: List[Dict[str, Any]] = []

            def _worker(slot: int) -> Dict[str, Any]:
                try:
                    barrier.wait(timeout=5.0)
                except Exception:
                    pass
                try:
                    out = _send_single_request(method, target_url, req_headers, params, json_body, raw_body, timeout)
                    out["slot"] = slot
                    return out
                except Exception as exc:
                    return {"slot": slot, "status": 0, "length": 0, "error": str(exc)[:140], "body": "", "headers": {}, "simhash": 0, "body_preview": ""}

            with ThreadPoolExecutor(max_workers=burst) as pool:
                futures = [pool.submit(_worker, i) for i in range(burst)]
                for f in futures:
                    burst_results.append(f.result())

            requests_sent += burst
            statuses = [r["status"] for r in burst_results]
            success_2xx = sum(1 for s in statuses if 200 <= s < 300)
            if success_2xx > 1:
                anomalies.append(
                    {
                        "type": "parallel_burst_multi_success",
                        "step": step_name,
                        "burst_size": burst,
                        "success_2xx_count": success_2xx,
                        "statuses": statuses,
                    }
                )

            first_ok = next((r for r in burst_results if r.get("status", 0) > 0), burst_results[0])
            captured = state.extract_from_response(
                rendered_step.get("extract") or {},
                first_ok.get("body", ""),
                first_ok.get("headers", {}),
            )
            state.last_status = first_ok.get("status")
            state.last_body = first_ok.get("body", "")
            state.last_headers = first_ok.get("headers", {})

            entry = {
                "step_index": idx,
                "name": step_name,
                "method": method,
                "url": target_url,
                "parallel_burst": burst,
                "statuses": statuses,
                "success_2xx_count": success_2xx,
                "lengths": [r.get("length", 0) for r in burst_results],
                "body_preview": first_ok.get("body_preview", ""),
                "captured_vars": captured,
            }
            step_by_name[step_name] = {
                "status": first_ok.get("status", 0),
                "length": first_ok.get("length", 0),
                "simhash": first_ok.get("simhash", 0),
            }
            step_results.append(entry)

    return {
        "ok": True,
        "dry_run": False,
        "live_executed": True,
        "program_handle": program_handle,
        "base_url": base_url,
        "policy": gate,
        "requests_sent": requests_sent,
        "budget": request_budget,
        "anomalies": anomalies,
        "results": step_results,
        "state_vars_keys": sorted(state.vars.keys()),
    }
