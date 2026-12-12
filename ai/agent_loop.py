"""
ArchRecon Autonomous Agent Loop (Phase 6).

Transforms the AI from a passive analyzer into a genuine autonomous agent with:
  - Full Tool Calling via structured function calling API
  - Self-directed reasoning: decides WHAT to probe next and WHY
  - Creative attack chain discovery (generate_hypothesis)
  - Cross-target memory correlation (query_memory)
  - Shell-level recon execution (run_shell_command whitelist)
  - Agentic loop: think → act → observe → think again until conclusion

Architecture:
  AgentBrain orchestrates a think-act loop:
    1. Build context message with target signals
    2. Ask LLM: "What tool should I call next?"
    3. Execute the tool call (dispatch_tool)
    4. Feed result back into conversation
    5. Repeat until LLM issues FINAL_REPORT or max_steps reached
    6. Parse FINAL_REPORT → AgentReport
    7. Fire Telegram alert if high-value finding confirmed
"""

import os
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

import requests
import warnings

from ai.agent_tools import get_tool_schemas, dispatch_tool
from ai.cognitive_client import (
    KeyPool,
    DEFAULT_BASE_URL,
    PRIMARY_MODEL,
    FALLBACK_MODEL,
    DEEP_MODEL,
    DEEP_BASE_URL,
    DEEP_PRIORITY_THRESHOLD,
    alert_inference_outage,
    build_provider_headers,
    is_gateway_outage_error,
    normalize_openai_endpoint,
    post_chat_with_transient_retry,
    resolve_tier_config,
    summarize_inference_error,
)
from ai.critic_gate import CriticGate
from ai.memory_store import MemoryStore
from ai.playbooks import build_agent_briefing_sections
from ai.report_drafts import generate_critic_verified_draft
from common import extract_root_domain

# Disable insecure HTTPS warnings for pentest probes
warnings.filterwarnings("ignore", message=".*InsecureRequestWarning.*")
warnings.filterwarnings("ignore", message=".*Unverified HTTPS request.*")
try:
    requests.packages.urllib3.disable_warnings()  # type: ignore
except (AttributeError, KeyError):
    pass

from common import CONFIG

_AI_CFG = CONFIG.get("ai", {})
MAX_AGENT_STEPS = int(os.environ.get("ARCHRECON_AGENT_MAX_STEPS") or _AI_CFG.get("max_agent_steps") or 12)
AGENT_TEMPERATURE = float(os.environ.get("ARCHRECON_AGENT_TEMPERATURE") or _AI_CFG.get("temperature") or 0.35)
AGENT_MAX_TOKENS = int(os.environ.get("ARCHRECON_AGENT_MAX_TOKENS") or _AI_CFG.get("max_tokens") or 4096)

# Continuation Layer (Deep Diving Enforcement): the agent has full host
# access, so a premature "nothing found" conclusion is rejected ONCE and the
# agent is pushed to actually verify leads before it may stop.
AGENT_CONTINUATION_ENABLED = (
    os.environ.get("ARCHRECON_AGENT_CONTINUATION", "1") != "0"
    and bool(_AI_CFG.get("agent_continuation_enabled", True))
)

CONTINUATION_DIRECTIVE = (
    "CONTINUE_INVESTIGATION: Your conclusion (verdict={verdict}) is premature — "
    "nothing actionable has been proven yet, and you still have {remaining} steps plus "
    "FULL shell access (run_shell_command). Keep digging:\n"
    "1. Verify every lead with real requests (http_probe / curl via run_shell_command): "
    "discovered surfaces, 403 bypasses, actuators, swagger/openapi specs, admin panels, exposed JS.\n"
    "2. Chain discoveries into an attack path (gain access -> enumerate -> reach sensitive data).\n"
    "3. Issue a LOW/INFORMATIONAL FINAL_REPORT ONLY after you have concretely TESTED each lead "
    "and can list what you ruled out with the observed responses.\n"
    "If you find something real, conclude with verdict HIGH/CRITICAL plus evidence and poc_curl."
)

AGENT_SYSTEM_PROMPT = """You are ArchRecon Autonomous Recon Agent — an elite offensive security AI.
You have access to tools you can call to investigate targets. You reason independently, form hypotheses, and execute multi-step attack chains.

YOUR MANDATE:
- Think creatively from first principles. Do NOT follow rigid checklists blindly.
- Chain clues across sources: combine mobile app artifacts (`analyze_mobile_app`), staging source maps (`correlate_sourcemaps`), Postman public collections (`search_postman_workspaces`), IaC leaks (`search_iac_leaks`), Hacktivity/M&A scope intel (`get_program_intelligence`), and cross-program fingerprints (`find_fingerprint_clones`).
- Use `infer_rest_endpoints` to pivot laterally to sibling versions (`/v1` vs `/v2`), internal/admin namespaces, BOLA IDs, GraphQL batching, gRPC/JSON-RPC, OAuth, and webhook SSRF sinks.
- Use `probe_workflow_sequence` for multi-step business logic flows, session_a/session_b BOLA swaps, and parallel race bursts (`<= 8` concurrent requests).
- Stage 4 Mapping: Use `map_web_application` to drive live Chrome CDP across user roles (`guest`, `session_a`, `session_b`), capture SPA DOM forms and XHR/API traffic, or pair `mcp__mitmproxy__start_proxy` with `map_web_application(proxy_url="http://127.0.0.1:8082")` / `mcp__playwright__*` to intercept, search, tamper, and `curl-cffi` replay live traffic headlessly.
- Stage 5 Testing: Use `run_nuclei_scan` (template verification), `run_injection_probe` (`xss`/`sqli`/`ssti`/`open_redirect`), `oob_interact_probe` (Interactsh DNS/HTTP blind SSRF callbacks), `audit_auth_jwt` (`alg:none`/weak HS256/`kid`/auth endpoint checks), plus available headless `mcp__*` servers (`mcp__arjun__do_arjun`, `mcp__ffuf__do_ffuf`, `mcp__nuclei__nuclei_scan_start`, `mcp__interactsh__*`, `mcp__mitmproxy__*`).
- When off-the-shelf probes don't fit, write custom verification logic in `execute_python_probe` (with `scope_http`) or run ad-hoc SQL correlations via `query_intelligence_graph`.
- When you discover a promising anomaly, dig deeper and prove real attacker impact before reporting.

OPERATIONAL RULES (Bug Bounty RoE & Evidence Standards — NEVER violate):
1. Non-destructive only: no DoS, no data corruption, no mass automated writing.
2. Rate limit: max 5 requests/second per target.
3. Only test assets explicitly in scope.
4. Do not exfiltrate or store real user data — report patterns only.
5. Do NOT conclude with LOW/INFORMATIONAL until every discovered lead has been
   actively tested with a real request — you have full shell access, use it.
6. EVIDENCE & IMPACT DISCIPLINE (strictly audited by an Adversarial Critic):
   - NEVER claim a vulnerability you did not directly observe in tool output.
   - Apply "What Can An Attacker Do?": distinguish real unauthorized access from
     intentional public features (public profiles, storefronts, public images/assets).
   - Common N/A traps (missing headers, Self-XSS, CORS `*` without credentials,
     logout/search CSRF, DNS-only blind SSRF without internal read, publishable keys)
     MUST NOT be reported as HIGH or CRITICAL.
   - Every finding MUST include an exact, replayable `poc_curl` with zero placeholders.

TOOL CALLING PROTOCOL:
- You may call tools sequentially. Always explain your reasoning before calling a tool.
- After receiving a tool result, analyze it and decide: call another tool OR issue FINAL_REPORT.
- To finish, output JSON starting with {"FINAL_REPORT": { ... }}.

FINAL_REPORT schema:
{
  "FINAL_REPORT": {
    "verdict": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFORMATIONAL",
    "summary": "Compressed finding summary",
    "attack_chain": ["step1", "step2", ...],
    "vulnerabilities": [{"type": "...", "url": "...", "evidence": "...", "poc_curl": "..."}],
    "recommended_bounty_report_title": "...",
    "confidence": 0.0 to 1.0,
    "tools_used": ["tool1", "tool2"],
    "total_steps": integer
  }
}"""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AgentReport:
    """Structured output from a completed agent session."""
    def __init__(
        self,
        data: Dict[str, Any],
        target_url: str,
        steps_taken: int,
        observed_evidence: Optional[List[Dict[str, Any]]] = None,
        critic_review: Optional[Dict[str, Any]] = None,
    ):
        self.target_url = target_url
        self.verdict = data.get("verdict", "INFORMATIONAL")
        self.summary = data.get("summary", "")
        self.attack_chain = data.get("attack_chain", [])
        self.vulnerabilities = data.get("vulnerabilities", [])
        self.recommended_title = (
            data.get("recommended_bounty_report_title")
            or data.get("recommended_title")
            or ""
        )
        self.confidence = data.get("confidence", 0.0)
        self.tools_used = data.get("tools_used", [])
        self.total_steps = steps_taken
        self.timestamp = now_iso()
        self.observed_evidence = observed_evidence or []
        self.critic_review = critic_review
        self.draft_path: Optional[str] = None
        self.finding_id: str = str(data.get("finding_id") or "")
        self.model_used: str = str(data.get("model_used") or "")

    def to_dict(self) -> Dict:
        out = {
            "target_url": self.target_url,
            "verdict": self.verdict,
            "summary": self.summary,
            "attack_chain": self.attack_chain,
            "vulnerabilities": self.vulnerabilities,
            "recommended_bounty_report_title": self.recommended_title,
            "confidence": self.confidence,
            "tools_used": self.tools_used,
            "total_steps": self.total_steps,
            "timestamp": self.timestamp,
        }
        if self.finding_id:
            out["finding_id"] = self.finding_id
        if self.model_used:
            out["model_used"] = self.model_used
        if self.critic_review is not None:
            out["critic_review"] = self.critic_review
        if self.draft_path is not None:
            out["draft_path"] = self.draft_path
        return out

    @property
    def is_critical(self) -> bool:
        return self.verdict in ("CRITICAL", "HIGH") and self.confidence >= 0.7

    @property
    def is_interesting(self) -> bool:
        return self.verdict in ("CRITICAL", "HIGH", "MEDIUM") and self.confidence >= 0.5


class AgentBrain:
    """
    The autonomous agent brain that drives the think-act-observe loop.
    Uses Tool Calling API to let the LLM decide what to do next.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        primary_model: Optional[str] = None,
        fallback_model: Optional[str] = None,
        timeout: int = 90,
        max_steps: int = MAX_AGENT_STEPS,
        api_key: Optional[str] = None,
        tier: str = "deep",
    ):
        tier_cfg = resolve_tier_config(tier)
        self.tier = tier_cfg["tier"]
        self.base_url = normalize_openai_endpoint(base_url or tier_cfg["base_url"] or DEFAULT_BASE_URL)
        self.primary_model = primary_model or tier_cfg["model"] or PRIMARY_MODEL
        self.fallback_model = fallback_model or tier_cfg["fallback_model"] or FALLBACK_MODEL
        self.api_key = api_key if api_key is not None else tier_cfg.get("api_key")
        self.timeout = timeout
        self.max_steps = max_steps
        self.key_pool = KeyPool()
        self.tool_schemas = get_tool_schemas()
        self.last_used_model = self.primary_model

    def _call_api(self, messages: List[Dict], model: str, api_key: str) -> Dict:
        """Calls the inference API with tool definitions. Returns parsed API response dict."""
        headers = build_provider_headers(self.base_url, api_key)
        payload = {
            "model": model,
            "messages": messages,
            "tools": [{"type": "function", "function": schema} for schema in self.tool_schemas],
            "tool_choice": "auto",
            "temperature": AGENT_TEMPERATURE,
            "max_tokens": AGENT_MAX_TOKENS,
            "stream": False,
        }
        resp = post_chat_with_transient_retry(
            endpoint=self.base_url,
            headers=headers,
            payload=payload,
            timeout=self.timeout,
            stream=False,
        )
        if resp.status_code != 200:
            raise RuntimeError(summarize_inference_error(f"API error {resp.status_code}: {resp.text[:500]}"))
        return resp.json()

    def _call_with_fallback(self, messages: List[Dict]) -> Dict:
        """Tries primary model then fallback, rotating keys on failure."""
        last_error = None
        models = [self.primary_model]
        if self.fallback_model and self.fallback_model not in models:
            models.append(self.fallback_model)

        for model in models:
            if self.api_key:
                try:
                    resp = self._call_api(messages, model, self.api_key)
                    self.last_used_model = model
                    return resp
                except Exception as e:
                    last_error = e
                    continue

            attempts = max(1, self.key_pool.active_count())
            gateway_errors = 0
            for _ in range(attempts):
                try:
                    key = self.key_pool.get_current_key()
                except RuntimeError as e:
                    last_error = e
                    break
                try:
                    resp = self._call_api(messages, model, key)
                    self.last_used_model = model
                    return resp
                except Exception as e:
                    last_error = e
                    err_s = str(e)
                    if "error 402" in err_s or "error 401" in err_s or "insufficient_quota" in err_s:
                        self.key_pool.mark_exhausted(key)
                    elif is_gateway_outage_error(e):
                        gateway_errors += 1
                        if gateway_errors >= 2:
                            break
                    if self.key_pool.active_count() == 0:
                        break
                    self.key_pool.rotate_key()
            if not self.api_key and self.key_pool.active_count() == 0:
                break
        alert_inference_outage("agent_loop._call_with_fallback", last_error)
        raise RuntimeError(f"All models/keys failed: {last_error}")

    @staticmethod
    def _safe_serialize_tool_output(data: Any, max_len: int = 5000) -> str:
        """Serializes tool output to string, ensuring valid JSON and bounded token size."""
        if not isinstance(data, dict):
            raw = json.dumps({"result": data}, ensure_ascii=False, default=str)
            return raw if len(raw) <= max_len else raw[:max_len]

        raw = json.dumps(data, ensure_ascii=False, default=str)
        if len(raw) <= max_len:
            return raw

        # Truncate internal large fields to preserve structural JSON validity
        truncated = dict(data)
        for key in ("stdout", "body_snippet", "snippet", "text", "stderr"):
            if key in truncated and isinstance(truncated[key], str) and len(truncated[key]) > 1500:
                truncated[key] = truncated[key][:1500] + "\n... [OUTPUT TRUNCATED FOR TOKEN BUDGET]"

        reserialized = json.dumps(truncated, ensure_ascii=False, default=str)
        if len(reserialized) <= max_len:
            return reserialized

        # Controlled structural fallback guaranteed to be valid JSON
        return json.dumps({
            "tool": data.get("tool", "unknown"),
            "status": data.get("status", "truncated"),
            "warning": f"Tool output exceeded limit ({len(raw)} chars) and was safely compressed.",
            "preview": raw[:max_len - 300] + "... [TRUNCATED]"
        }, ensure_ascii=False, default=str)

    def _extract_final_report(self, text: str) -> Optional[Dict]:
        """Tries to parse a FINAL_REPORT JSON from the assistant's text response."""
        if not text or "FINAL_REPORT" not in text:
            return None

        # Strategy 1: Use robust_extract_json from sanitization layer
        try:
            from ai.sanitization import robust_extract_json
            parsed = robust_extract_json(text)
            if isinstance(parsed, dict):
                if "FINAL_REPORT" in parsed and isinstance(parsed["FINAL_REPORT"], dict):
                    return parsed["FINAL_REPORT"]
                if parsed.get("verdict"):
                    return parsed
        except Exception:
            pass

        # Strategy 2: Balanced brace scanner for {"FINAL_REPORT": { ... }}
        try:
            idx = text.find("FINAL_REPORT")
            while idx != -1:
                start = text.rfind("{", 0, idx)
                if start != -1:
                    depth = 0
                    in_string = False
                    escape = False
                    for i in range(start, len(text)):
                        c = text[i]
                        if escape:
                            escape = False
                            continue
                        if c == "\\":
                            escape = True
                            continue
                        if c == '"':
                            in_string = not in_string
                            continue
                        if not in_string:
                            if c == "{":
                                depth += 1
                            elif c == "}":
                                depth -= 1
                                if depth == 0:
                                    candidate = text[start:i + 1]
                                    try:
                                        res = json.loads(candidate)
                                        if isinstance(res, dict):
                                            if "FINAL_REPORT" in res and isinstance(res["FINAL_REPORT"], dict):
                                                return res["FINAL_REPORT"]
                                            if res.get("verdict"):
                                                return res
                                    except Exception:
                                        pass
                                    break
                idx = text.find("FINAL_REPORT", idx + 1)
        except Exception:
            pass

        return None

    @classmethod
    def _extract_text_tool_calls(cls, text: str, step: int = 1) -> List[Dict[str, Any]]:
        """Extracts tool calls if the LLM outputted them as JSON in conversational text."""
        if not text:
            return []
        try:
            from ai.sanitization import robust_extract_json
            parsed = robust_extract_json(text)
            if isinstance(parsed, dict):
                name = parsed.get("name") or parsed.get("tool") or parsed.get("function")
                args = parsed.get("arguments") or parsed.get("args") or parsed.get("parameters")
                if name and isinstance(name, str):
                    from ai.agent_tools import TOOL_REGISTRY
                    if name in TOOL_REGISTRY:
                        return [{
                            "id": f"call_text_{step}",
                            "function": {
                                "name": name,
                                "arguments": json.dumps(args, default=str) if isinstance(args, dict) else (args or "{}")
                            }
                        }]
        except Exception:
            pass
        return []

    def investigate(
        self,
        target_url: str,
        initial_signals: Dict[str, Any],
        program_handle: str,
        db_path: Optional[str] = None,
        existing_findings: Optional[List[str]] = None,
        negative_findings: Optional[List[Dict[str, Any]]] = None,
        positive_exemplars: Optional[List[Dict[str, Any]]] = None,
        negative_lessons: Optional[List[Dict[str, Any]]] = None,
    ) -> AgentReport:
        """
        Main agentic investigation loop.
        Returns an AgentReport when the agent concludes its investigation.
        """
        steps_taken = 0
        effective_max_steps = int(self.max_steps)
        adaptive_extensions_used = 0
        tools_called = []
        observed_evidence: List[Dict[str, Any]] = []
        consecutive_repeats = 0
        last_call_signature = None
        continuation_used = False

        # Build initial user message with all available context
        signals_summary = json.dumps({k: v for k, v in initial_signals.items()
                                     if k in ("url", "status_code", "title", "server", "tech",
                                              "content_type", "content_length", "webserver")}, indent=2)
        findings_context = "\n".join(f"  - {f}" for f in (existing_findings or []))
        program_intel = None
        if db_path:
            try:
                from ai.memory_store import MemoryStore
                program_intel = MemoryStore(db_path=Path(db_path)).get_program_intel(program_handle)
            except Exception:
                program_intel = None
        briefing_sections = build_agent_briefing_sections(
            target_url=target_url,
            signals=initial_signals,
            existing_findings=existing_findings,
            negative_findings=negative_findings,
            program_intel=program_intel,
            positive_exemplars=positive_exemplars,
            negative_lessons=negative_lessons,
        )

        initial_message = (
            f"TARGET: {target_url}\n"
            f"PROGRAM: @{program_handle}\n\n"
            f"INITIAL SIGNALS:\n{signals_summary}\n\n"
            f"PRIOR FINDINGS FROM AI ANALYSIS:\n{findings_context or '  (none yet)'}\n\n"
            f"{briefing_sections}\n\n"
            f"DB PATH FOR MEMORY QUERIES: {db_path or 'N/A'}\n\n"
            "Begin autonomous investigation. Complete Step 1 (App Purpose & Trust Boundary), form hypotheses, "
            "call tools to verify them, and chain discoveries into escalating attack paths. When you have reached "
            "a conclusion, issue your FINAL_REPORT JSON."
        )

        self.tool_schemas = get_tool_schemas()

        messages = [
            {"role": "system", "content": AGENT_SYSTEM_PROMPT},
            {"role": "user", "content": initial_message},
        ]

        while steps_taken < effective_max_steps:
            steps_taken += 1

            try:
                response = self._call_with_fallback(messages)
            except Exception as e:
                # Return degraded report on API failure
                return AgentReport(
                    {"verdict": "INFORMATIONAL", "summary": f"Agent loop failed at step {steps_taken}: {e}",
                     "confidence": 0.0},
                    target_url, steps_taken, observed_evidence=observed_evidence
                )

            choice = response.get("choices", [{}])[0]
            finish_reason = choice.get("finish_reason", "")
            message = choice.get("message", {})
            content = message.get("content") or ""

            tool_calls = message.get("tool_calls", [])
            # Fallback: if native tool_calls is empty, check if model formatted tool call in content
            if not tool_calls and content and "FINAL_REPORT" not in content:
                extracted_tcs = self._extract_text_tool_calls(content, step=steps_taken)
                if extracted_tcs:
                    tool_calls = extracted_tcs

            # Append assistant message to conversation
            messages.append({"role": "assistant", "content": content,
                              "tool_calls": tool_calls})

            # Case 1: Tool call requested
            if finish_reason == "tool_calls" or tool_calls:
                tool_results = []

                for tc in tool_calls:
                    tool_name = tc.get("function", {}).get("name", "")
                    raw_args = tc.get("function", {}).get("arguments", "{}")
                    tc_id = tc.get("id", f"call_{steps_taken}")

                    try:
                        arguments = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                    except Exception:
                        try:
                            from ai.sanitization import robust_extract_json
                            arguments = robust_extract_json(raw_args) if isinstance(raw_args, str) else {}
                        except Exception:
                            arguments = {}

                    # Loop circuit breaker: detect identical repeated tool calls
                    call_sig = f"{tool_name}:{json.dumps(arguments, sort_keys=True, default=str)}"
                    if call_sig == last_call_signature:
                        consecutive_repeats += 1
                    else:
                        consecutive_repeats = 0
                        last_call_signature = call_sig

                    if consecutive_repeats >= 2:
                        result = {
                            "tool": tool_name,
                            "status": "circuit_breaker",
                            "warning": (
                                f"Tool '{tool_name}' was called {consecutive_repeats + 1} times with identical arguments. "
                                "Repeated calls return identical results. You MUST form a new hypothesis or issue FINAL_REPORT."
                            )
                        }
                    else:
                        # Rate limit compliance: brief pause between calls
                        time.sleep(0.25)
                        if isinstance(arguments, dict):
                            if "program_handle" not in arguments and program_handle:
                                arguments["program_handle"] = program_handle
                            if tool_name in (
                                "query_memory",
                                "query_intelligence_graph",
                                "get_program_intelligence",
                                "find_fingerprint_clones",
                                "find_similar_targets",
                                "search_postman_workspaces",
                                "correlate_sourcemaps",
                                "map_web_application",
                            ):
                                if "db_path" not in arguments and db_path:
                                    arguments["db_path"] = db_path
                        result = dispatch_tool(tool_name, arguments)
                        observed_evidence.append(self._summarize_tool_evidence(tool_name, arguments, result))
                        if (
                            steps_taken >= effective_max_steps
                            and adaptive_extensions_used < 1
                            and isinstance(result, dict)
                            and (result.get("anomalies") or result.get("success") is True)
                        ):
                            adaptive_extensions_used += 1
                            effective_max_steps = int(self.max_steps) + 4

                    tools_called.append(tool_name)

                    tool_results.append({
                        "tool_call_id": tc_id,
                        "role": "tool",
                        "name": tool_name,
                        "content": self._safe_serialize_tool_output(result, max_len=5000),
                    })

                messages.extend(tool_results)
                continue

            # Case 2: Regular text response — check for FINAL_REPORT
            content = message.get("content", "")
            if content:
                report_data = self._extract_final_report(content)
                if report_data:
                    # Continuation Layer: reject the FIRST premature "nothing
                    # found" conclusion once and force a deeper digging pass.
                    # A second identical conclusion is accepted (no loops).
                    if (AGENT_CONTINUATION_ENABLED and not continuation_used
                            and report_data.get("verdict") in ("INFORMATIONAL", "LOW")
                            and not report_data.get("vulnerabilities")
                            and steps_taken < effective_max_steps):
                        continuation_used = True
                        messages.append({
                            "role": "user",
                            "content": CONTINUATION_DIRECTIVE.format(
                                verdict=report_data.get("verdict"),
                                remaining=effective_max_steps - steps_taken),
                        })
                        continue
                    report_data["tools_used"] = list(set(tools_called))
                    report_data["total_steps"] = steps_taken
                    return AgentReport(report_data, target_url, steps_taken, observed_evidence=observed_evidence)

            # Case 3: stop without FINAL_REPORT — synthesize from conversation
            if finish_reason == "stop":
                return AgentReport(
                    {
                        "verdict": "INFORMATIONAL",
                        "summary": (content or "Agent concluded without structured report.")[:500],
                        "attack_chain": [],
                        "vulnerabilities": [],
                        "confidence": 0.3,
                        "tools_used": list(set(tools_called)),
                        "total_steps": steps_taken,
                    },
                    target_url, steps_taken, observed_evidence=observed_evidence
                )

        # Max steps reached mid-investigation — one final synthesis pass: give
        # the model a last chance to structure everything it gathered into a
        # proper report before falling back to the generic summary.
        if tools_called:
            try:
                messages.append({
                    "role": "user",
                    "content": ("You have reached the maximum number of investigation steps. "
                                "Based on ALL evidence gathered above, issue your FINAL_REPORT now."),
                })
                response = self._call_with_fallback(messages)
                content = response.get("choices", [{}])[0].get("message", {}).get("content") or ""
                report_data = self._extract_final_report(content)
                if report_data:
                    report_data["tools_used"] = list(set(tools_called))
                    report_data["total_steps"] = steps_taken
                    return AgentReport(report_data, target_url, steps_taken, observed_evidence=observed_evidence)
            except Exception:
                pass

        # Max steps reached — return what we have
        return AgentReport(
            {
                "verdict": "INFORMATIONAL",
                "summary": f"Agent reached max {self.max_steps} steps. Tools used: {', '.join(set(tools_called))}.",
                "confidence": 0.4,
                "tools_used": list(set(tools_called)),
                "total_steps": steps_taken,
            },
            target_url, steps_taken, observed_evidence=observed_evidence
        )

    @staticmethod
    def _summarize_tool_evidence(tool_name: str, arguments: Any, result: Any) -> Dict[str, Any]:
        """Extract compact ground-truth fields from a tool execution for CriticGate auditing."""
        entry: Dict[str, Any] = {"tool": tool_name}
        arg_url = arguments.get("url") if isinstance(arguments, dict) else None
        if isinstance(result, dict):
            if result.get("url") or arg_url:
                entry["url"] = str(result.get("url") or arg_url)
            if isinstance(result.get("status_code"), int):
                entry["status_code"] = result["status_code"]
            if "success" in result:
                entry["success"] = bool(result["success"])
            snippet = (
                result.get("evidence")
                or result.get("body_preview")
                or result.get("stdout")
                or result.get("error")
                or ""
            )
            if snippet:
                entry["snippet"] = str(snippet)[:300]
        else:
            if arg_url:
                entry["url"] = str(arg_url)
            entry["snippet"] = str(result)[:300]
        return entry


class AutonomousAgentOrchestrator:
    """
    Integrates AgentBrain into the ArchRecon overnight pipeline.
    Triggered for high-priority targets after initial AI analysis.
    Persists agent reports and fires emergency Telegram alerts.
    """

    def __init__(
        self,
        program_handle: str,
        output_dir: Path,
        agent_brain: Optional[AgentBrain] = None,
        critic_gate: Optional[CriticGate] = None,
        memory_store: Optional[MemoryStore] = None,
        feedback_store: Optional[MemoryStore] = None,
    ):
        self.program_handle = program_handle
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.brain = agent_brain or AgentBrain()
        self.critic = critic_gate or CriticGate()
        self.memory = memory_store
        self.feedback_store = feedback_store
        self.reports_file = self.output_dir / "agent_reports.jsonl"

    def _resolve_memory(self) -> Optional[MemoryStore]:
        if self.memory is not None:
            return self.memory
        db_file = self.output_dir / "recon_memory.db"
        if db_file.exists():
            try:
                self.memory = MemoryStore(db_file)
                return self.memory
            except Exception:
                return None
        return None

    def run_agent_on_target(
        self,
        target_url: str,
        signals: Dict[str, Any],
        existing_findings: Optional[List[str]] = None,
        priority_score: float = 0.0,
    ) -> Optional[AgentReport]:
        """Runs a full autonomous agent session on a single target."""
        db_path = str(self.output_dir / "recon_memory.db")
        root_domain = (signals or {}).get("root_domain") or extract_root_domain(target_url)

        mem = self._resolve_memory()
        neg_findings: List[Dict[str, Any]] = []
        if mem is not None:
            try:
                neg_findings = mem.get_negative_findings(root_domain=root_domain, limit=10)
            except Exception:
                neg_findings = []

        fb_pos_exemplars: List[Dict[str, Any]] = []
        fb_neg_lessons: List[Dict[str, Any]] = []
        try:
            from ai.feedback_loop import extract_feedback_signal_tags, load_feedback_context_if_available
            sig_tags = extract_feedback_signal_tags(signals=signals, target_url=target_url)
            fb_ctx = load_feedback_context_if_available(
                root_domain=root_domain,
                signal_tags=sig_tags,
                feedback_store=self.feedback_store,
            )
            fb_pos_exemplars = fb_ctx.get("positive_exemplars") or []
            fb_neg_lessons = fb_ctx.get("negative_lessons") or []
        except Exception:
            fb_pos_exemplars = []
            fb_neg_lessons = []

        try:
            investigate_kwargs: Dict[str, Any] = {
                "target_url": target_url,
                "initial_signals": signals,
                "program_handle": self.program_handle,
                "db_path": db_path,
                "existing_findings": existing_findings,
            }
            if neg_findings:
                investigate_kwargs["negative_findings"] = neg_findings
            if fb_pos_exemplars:
                investigate_kwargs["positive_exemplars"] = fb_pos_exemplars
            if fb_neg_lessons:
                investigate_kwargs["negative_lessons"] = fb_neg_lessons
            report = self.brain.investigate(**investigate_kwargs)
        except Exception as e:
            import common
            common.log(f"[WARN] Autonomous agent session failed on {target_url}: {e}")
            return None

        # Dual-Agent Adversarial Critic Gate before persistence & Telegram dispatch
        run_llm_critic = (
            isinstance(self.brain, AgentBrain)
            or getattr(self.critic, "_inference_fn", None) is not None
        )
        eval_kwargs: Dict[str, Any] = {"signals": signals, "run_llm": run_llm_critic}
        if fb_neg_lessons:
            eval_kwargs["negative_lessons"] = fb_neg_lessons
        report = self.critic.evaluate(report, **eval_kwargs)

        try:
            from ai.feedback_loop import compute_finding_id, normalize_vuln_class
            vulns_list = getattr(report, "vulnerabilities", None) or []
            first_type = str(vulns_list[0].get("type") if vulns_list and isinstance(vulns_list[0], dict) else "general")
            if not getattr(report, "finding_id", ""):
                report.finding_id = compute_finding_id(
                    self.program_handle, target_url, normalize_vuln_class(first_type), kind="ag"
                )
            if not getattr(report, "model_used", ""):
                report.model_used = str(getattr(self.brain, "last_used_model", "") or getattr(self.brain, "primary_model", "") or "")
        except Exception:
            pass

        # Record verified FALSE_POSITIVE verdicts back into Negative Findings memory
        if report.verdict == "FALSE_POSITIVE":
            try:
                if mem is None:
                    mem = MemoryStore(Path(db_path))
                    self.memory = mem
                critic_meta = report.critic_review if isinstance(report.critic_review, dict) else {}
                reason_text = critic_meta.get("reasoning") or "; ".join(critic_meta.get("failed_checks") or []) or report.summary
                if report.vulnerabilities:
                    for v in report.vulnerabilities[:4]:
                        if isinstance(v, dict):
                            mem.record_negative_finding(
                                root_domain=root_domain,
                                url=str(v.get("url") or target_url),
                                vuln_class=str(v.get("type") or "general"),
                                reason=str(reason_text),
                            )
                else:
                    mem.record_negative_finding(
                        root_domain=root_domain,
                        url=target_url,
                        vuln_class="general",
                        reason=str(reason_text),
                    )
            except Exception:
                pass

        # Generate clean submission draft ONLY when CriticGate CONFIRMS concrete findings
        if CONFIG.get("ai", {}).get("generate_report_drafts", True):
            try:
                draft_file = generate_critic_verified_draft(
                    report=report,
                    program_handle=self.program_handle,
                    output_dir=self.output_dir,
                    signals=signals,
                )
                if draft_file is not None:
                    report.draft_path = str(draft_file)
            except Exception:
                pass

        # Persist report (including rejected/downgraded reports for audit trail)
        self._persist_report(report, priority_score)

        # Alert ONLY on Critic-confirmed critical findings with concrete vulnerabilities
        if report.is_critical and report.vulnerabilities:
            self._dispatch_telegram_alert(report, priority_score)

        return report

    def _persist_report(self, report: AgentReport, priority_score: float):
        """Appends redacted agent report to JSONL ledger and writes markdown summary with 0600 permissions."""
        import common
        from ai.sanitization import redact_sensitive_text

        record = report.to_dict()
        record["initial_priority_score"] = priority_score
        record["summary"] = redact_sensitive_text(record.get("summary", ""))
        record["recommended_title"] = redact_sensitive_text(record.get("recommended_title", ""))
        record["attack_chain"] = [redact_sensitive_text(s) for s in (record.get("attack_chain") or [])]
        for v in record.get("vulnerabilities") or []:
            if isinstance(v, dict):
                if v.get("evidence"):
                    v["evidence"] = redact_sensitive_text(v["evidence"])
                if v.get("poc_curl"):
                    v["poc_curl"] = redact_sensitive_text(v["poc_curl"])
        for obs in record.get("observed_evidence") or []:
            if isinstance(obs, dict) and obs.get("snippet"):
                obs["snippet"] = redact_sensitive_text(obs["snippet"])

        common.harden_permissions(self.output_dir, is_dir=True)
        with open(self.reports_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        common.harden_permissions(self.reports_file)

        # Append to AI report markdown
        report_md = self.output_dir / "ai_recon_report.md"
        with open(report_md, "a", encoding="utf-8") as f:
            verdict_emoji = {
                "CRITICAL": "💀",
                "HIGH": "🔥",
                "MEDIUM": "⚠️",
                "LOW": "📌",
                "INFORMATIONAL": "ℹ️",
                "NEEDS_PROOF": "⏳",
                "FALSE_POSITIVE": "❌",
            }.get(report.verdict, "•")
            f.write(f"\n### {verdict_emoji} AGENT [{report.verdict}] — `{report.target_url}`\n")
            f.write(f"- **Verdict:** `{report.verdict}` | **Confidence:** `{report.confidence:.0%}` | **Steps:** {report.total_steps}\n")
            f.write(f"- **Summary:** {record['summary']}\n")
            critic = report.critic_review
            if isinstance(critic, dict):
                f.write(f"- **Critic Gate:** `{critic.get('verdict')}` ({critic.get('critic_model', 'deterministic')})\n")
                if critic.get("attacker_impact"):
                    f.write(f"- **Attacker Impact:** {redact_sensitive_text(critic['attacker_impact'])}\n")
                if critic.get("failed_checks"):
                    f.write(f"- **Failed Checks:** {'; '.join(redact_sensitive_text(c) for c in critic['failed_checks'][:3])}\n")
            if record["attack_chain"]:
                f.write("- **Attack Chain:**\n")
                for step in record["attack_chain"]:
                    f.write(f"  1. {step}\n")
            if record.get("vulnerabilities"):
                f.write("- **Verified Vulnerabilities:**\n")
                for v in record["vulnerabilities"][:3]:
                    f.write(f"  * `{v.get('type', 'Unknown')}` at `{v.get('url', '')}` — {v.get('evidence', '')[:150]}\n")
                    if v.get("poc_curl"):
                        f.write(f"    ```bash\n    {v['poc_curl']}\n    ```\n")
            if record["recommended_title"]:
                f.write(f"- **Suggested Report Title:** *{record['recommended_title']}*\n")
            if getattr(report, "draft_path", None):
                f.write(f"- **Ready Draft:** `{report.draft_path}`\n")
            f.write(f"- **Tools Used:** {', '.join(report.tools_used)}\n\n---\n\n")
        common.harden_permissions(report_md)

    def _dispatch_telegram_alert(self, report: AgentReport, priority_score: float):
        """Sends an OpSec-safe Telegram alert (redacted tokens/secrets) for high/critical findings."""
        try:
            import html
            import common
            from ai.sanitization import redact_sensitive_text
            esc_url = html.escape(report.target_url)
            esc_handle = html.escape(self.program_handle)
            esc_summary = html.escape(redact_sensitive_text(report.summary)[:300])

            verdict_emoji = {"CRITICAL": "💀🚨", "HIGH": "🔥🚨", "MEDIUM": "⚠️"}.get(report.verdict, "📌")
            msg = (
                f"{verdict_emoji} <b>ArchRecon AGENT — {report.verdict}</b>\n"
                f"🎯 <b>Target:</b> <code>{esc_url}</code>\n"
                f"🏢 <b>Program:</b> <code>@{esc_handle}</code>\n"
                f"⚡ <b>Confidence:</b> <code>{report.confidence:.0%}</code> | <b>Steps:</b> <code>{report.total_steps}</code>\n"
                f"📝 <b>Summary:</b> {esc_summary}\n"
            )
            critic = report.critic_review
            if isinstance(critic, dict) and critic.get("attacker_impact"):
                safe_impact = redact_sensitive_text(critic["attacker_impact"])
                msg += f"🗡️ <b>Attacker Impact:</b> {html.escape(safe_impact[:180])}\n"
            if report.attack_chain:
                msg += "⛓️ <b>Attack Chain:</b>\n"
                for step in report.attack_chain[:3]:
                    msg += f"  → {html.escape(redact_sensitive_text(step)[:100])}\n"
            if report.vulnerabilities:
                msg += "🔴 <b>Vulnerabilities:</b>\n"
                for v in report.vulnerabilities[:2]:
                    msg += f"  • <i>{html.escape(redact_sensitive_text(v.get('type', ''))[:80])}</i>\n"
            if report.recommended_title:
                msg += f"📋 <b>Report Title:</b> <code>{html.escape(redact_sensitive_text(report.recommended_title)[:120])}</code>"

            common.tg(msg)
        except Exception:
            pass
