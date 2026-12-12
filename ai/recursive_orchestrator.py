"""
Autonomous Recursive Recon Orchestrator (Phase 2).
Executes mathematically governed recursive investigation cycles on high-priority assets.
Applies:
  - Dynamic Priority Calculation (Signal * 0.6 + ROI * 0.4)
  - Geometric Priority Decay (Sn = Sn-1 * (1 - delta))
  - 80/20 Exploitation vs Exploration routing
  - Stateful Checkpointing and Deduplication
"""

import os
import json
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone

from ai.schemas import (
    TargetAssetContext,
    AIReconHandoff,
    AllocationStrategy
)
from ai.priority_engine import (
    compute_signal_score,
    compute_roi_score,
    compute_final_priority,
    apply_geometric_decay,
    determine_strategy,
    SignalMetrics
)
from ai.cognitive_client import CognitiveClient, DEEP_PRIORITY_THRESHOLD
from ai.tool_adapters import ToolAdapters
from ai.memory_store import MemoryStore
from ai.agent_loop import AutonomousAgentOrchestrator
from common import atomic_json_dump, extract_root_domain, log
import urllib.parse
import concurrent.futures


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RecursiveOrchestrator:
    def __init__(
        self,
        program_handle: str,
        output_dir: Optional[Path] = None,
        max_iterations: int = 2,
        decay_delta: float = 0.15,
        cognitive_client: Optional[CognitiveClient] = None,
        tool_adapters: Optional[ToolAdapters] = None,
        memory_store: Optional[MemoryStore] = None,
        feedback_store: Optional[MemoryStore] = None,
        tactical_executor: Optional[Any] = None,
        autonomous_agent: Optional[Any] = None,
        async_deep_dive: bool = False,
        max_deep_escalations_per_program: int = 3,
    ):
        self.program_handle = program_handle
        self.max_iterations = max_iterations
        self.decay_delta = decay_delta
        self.async_deep_dive = async_deep_dive
        self.max_deep_escalations_per_program = max(1, int(max_deep_escalations_per_program))
        self._deep_escalation_count = 0
        self._worker_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="DeepExploitation") if async_deep_dive else None
        self._pending_futures = []

        # Paths
        if output_dir:
            self.outdir = Path(output_dir)
        else:
            self.outdir = Path("run") / "recon" / program_handle
        self.outdir.mkdir(parents=True, exist_ok=True)

        self.state_file = self.outdir / "ai_recursive_state.json"
        self.handoffs_file = self.outdir / "cognitive_handoffs.jsonl"
        self.report_file = self.outdir / "ai_recon_report.md"

        # Engines
        from ai.tactical_executor import TacticalExecutor
        self.client = cognitive_client or CognitiveClient()
        self.tools = tool_adapters or ToolAdapters()
        self.memory = memory_store or MemoryStore(self.outdir / "recon_memory.db")
        self.feedback_store = feedback_store
        self.executor = tactical_executor or TacticalExecutor()
        if autonomous_agent is not None:
            self.agent = autonomous_agent
        elif cognitive_client is not None and not isinstance(cognitive_client, CognitiveClient):
            self.agent = None
        else:
            self.agent = AutonomousAgentOrchestrator(
                program_handle=program_handle,
                output_dir=self.outdir,
                memory_store=self.memory,
                feedback_store=self.feedback_store,
            )

        # State
        self.processed_urls = self._load_state()

    def _load_state(self) -> set:
        if self.state_file.exists():
            try:
                with open(self.state_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    return set(data.get("completed_targets", []))
            except Exception:
                pass
        return set()

    def drain_tasks(self, timeout: Optional[float] = None):
        """Wait for all pending asynchronous tactical and agent tasks to finish."""
        if self._worker_pool and self._pending_futures:
            concurrent.futures.wait(self._pending_futures, timeout=timeout)
            self._pending_futures = [f for f in self._pending_futures if not f.done()]

    def shutdown(self, wait: bool = True):
        """Cleanly shut down the background worker pool."""
        if self._worker_pool:
            self._worker_pool.shutdown(wait=wait)

    def _save_state(self):
        try:
            atomic_json_dump(self.state_file, {"completed_targets": list(self.processed_urls)})
        except Exception:
            pass

    def process_signal(self, signal: Dict[str, Any]) -> Optional[AIReconHandoff]:
        """Evaluates a raw httpx signal and runs recursive loops if priority justifies it."""
        url = signal.get("url")
        if not url or url in self.processed_urls or not url.startswith(("http://", "https://")):
            return None

        # Derive root domain using robust ccTLD-aware extractor
        root_domain = signal.get("root_domain") or extract_root_domain(url)

        # 1. Retrieve cross-target persistent memory for this root domain
        hist_ctx = self.memory.retrieve_context_for_target(url, root_domain)
        initial_endpoints = list(hist_ctx.get("known_endpoints", []))
        try:
            program_intel = self.memory.get_program_intel(self.program_handle)
        except Exception:
            program_intel = None

        # Build pure target-derived snippet separately from trusted internal scanner context
        from ai.sanitization import strip_scanner_self_echo
        raw_body = str(signal.get("body_snippet") or "")
        title_str = str(signal.get("title") or "")
        external_body = strip_scanner_self_echo(
            f"{title_str}\n{raw_body}".strip() if (title_str and raw_body) else (title_str or raw_body)
        )

        internal_notes: List[str] = []
        if signal.get("cookie_issues"):
            internal_notes.append(f"[Cookie Security Issues: {', '.join(str(x) for x in signal['cookie_issues'][:5])}]")
        if signal.get("redirect_host"):
            redir_status = "IN_SCOPE" if signal.get("redirect_in_scope") else f"VERIFY_SCOPE({signal.get('redirect_scope_reason', 'unknown')})"
            internal_notes.append(f"[Cross-Domain Redirect: {signal.get('redirect_host')} ({redir_status}) -> {signal.get('final_url', '')}]")
        intel_hdrs = signal.get("intel_headers") or {}
        if intel_hdrs.get("tracing_tags"):
            tags_s = ", ".join(str(x) for x in intel_hdrs["tracing_tags"][:4])
            internal_notes.append(f"[Tracing Headers: {tags_s} — header-only signal, verify /zipkin/api/v2/* before assuming UI exposure]")
        if intel_hdrs.get("env_headers"):
            internal_notes.append(f"[Env Disclosure Headers: {'; '.join(str(x) for x in intel_hdrs['env_headers'][:4])}]")
        auth_surf = signal.get("auth_surface") or {}
        if auth_surf:
            auth_parts = []
            if auth_surf.get("enum_candidates"):
                auth_parts.append(f"enum={','.join(auth_surf['enum_candidates'][:4])}")
            if auth_surf.get("form_actions"):
                auth_parts.append(f"forms={','.join(auth_surf['form_actions'][:4])}")
            if auth_surf.get("oauth_links"):
                auth_parts.append(f"oauth={','.join(auth_surf['oauth_links'][:2])}")
            if auth_parts:
                internal_notes.append(f"[Passive Auth Surface: {'; '.join(auth_parts)}]")

        # ArchHunter DFD Trust-Boundary & Mechanism Skill Context (strictly internal guidance, never target HTTP body)
        try:
            from pipeline.arch_dfd import get_host_dfd_insights, load_dfd_summary
            from ai.playbooks import load_archhunter_skill_excerpt, select_archhunter_skill_refs
            if not hasattr(self, "_dfd_summary_cache"):
                self._dfd_summary_cache = load_dfd_summary(self.outdir)
            dfd_hits = get_host_dfd_insights(self._dfd_summary_cache, url)
            if dfd_hits:
                signal["dfd_hypotheses"] = dfd_hits
                focused_dfd = [
                    f"{h.get('mechanism')}: {str(h.get('rationale') or '')[:120]}"
                    for h in dfd_hits[:2]
                ]
                internal_notes.append(f"[ArchHunter DFD: {' | '.join(focused_dfd)}]")
            skill_refs = select_archhunter_skill_refs(url, signal, dfd_hits)
            if skill_refs:
                excerpt = load_archhunter_skill_excerpt(skill_refs[0], max_chars=500)
                if excerpt:
                    internal_notes.append(f"[ArchHunter Skill ({skill_refs[0]}): {' '.join(excerpt.split())[:500]}]")
        except Exception:
            pass

        if hist_ctx.get("historical_summaries"):
            internal_notes.append(f"[Past Root Findings: {'; '.join(hist_ctx['historical_summaries'][:2])}]")
        if program_intel and (program_intel.get("accepted_vuln_classes") or program_intel.get("top_vuln_tags")):
            tags = program_intel.get("accepted_vuln_classes") or program_intel.get("top_vuln_tags") or []
            internal_notes.append(f"[Program High-Yield Tags: {', '.join(str(x) for x in tags[:5])}]")
        if hist_ctx.get("negative_findings"):
            neg_notes = "; ".join(
                f"{n.get('vuln_class', 'fp')}@{n.get('url', '')}"
                for n in hist_ctx["negative_findings"][:4]
            )
            internal_notes.append(f"[Known Clean/FP Routes: {neg_notes}]")
        try:
            ledger = self.memory.get_probe_ledger(url, root_domain=root_domain)
            if ledger.get("traps") or ledger.get("tried_actions"):
                internal_notes.append(
                    f"[Per-Domain Probe Ledger: traps={','.join(ledger['traps'][:4]) or 'none'} "
                    f"tried={','.join(ledger['tried_actions'][:6]) or 'none'}]"
                )
        except Exception:
            pass

        combined_tech = list(set(signal.get("tech", []) + hist_ctx.get("detected_tech_patterns", [])))
        merged_endpoints = list(dict.fromkeys(list(initial_endpoints) + list(auth_surf.get("form_actions") or [])))

        # 1b. Explicit Pre-Inference Map Stage (Recon -> Map -> Analyze -> Exploit)
        # Inspect JS bundles/chunks BEFORE CognitiveClient so SPAs with Next.js/Vite chunks
        # pass real API endpoints & id_params into TargetAssetContext rather than blind DISCARD.
        import common
        read_gate = common.check_action_policy(
            "deepdive_read", program_handle=self.program_handle, target_url=url
        )
        map_endpoints: List[str] = list(auth_surf.get("form_actions") or [])
        map_id_params: List[str] = []
        map_secrets: List[str] = []
        trust_map_note = ""
        js_urls = list(signal.get("js_urls") or [])
        if read_gate.get("allowed") and js_urls and not signal.get("spa_catchall"):
            def _js_rank(u: str) -> Tuple[int, str]:
                ul = u.lower()
                if any(k in ul for k in ("/chunks/app", "admin", "api", "main", "index", "app")):
                    return (0, ul)
                if any(k in ul for k in ("turbopack", "webpack", "vendor", "polyfill", "runtime")):
                    return (2, ul)
                return (1, ul)

            try:
                from ai.agent_tools import analyze_javascript

                for js_u in sorted(js_urls, key=_js_rank)[:3]:
                    js_res = analyze_javascript(js_u, timeout=8, program_handle=self.program_handle)
                    if js_res.get("status") == "ok":
                        map_endpoints.extend(js_res.get("endpoints_found") or [])
                        map_endpoints.extend(js_res.get("correlated_sourcemap_endpoints") or [])
                        map_id_params.extend(js_res.get("id_params") or [])
                        for sec in (js_res.get("high_entropy_secrets") or []):
                            map_secrets.append(f"{sec.get('type', 'secret')}:{sec.get('masked', '')}")
                        for jwt_s in (js_res.get("jwt_tokens") or []):
                            map_secrets.append(f"jwt:{jwt_s}")
            except Exception:
                pass
            map_endpoints = list(dict.fromkeys(map_endpoints))[:40]
            map_id_params = sorted(set(map_id_params))[:20]
            map_secrets = list(dict.fromkeys(map_secrets))[:10]
            merged_endpoints = list(dict.fromkeys(merged_endpoints + map_endpoints))[:40]
            if map_endpoints or map_secrets:
                trust_map_note = (
                    f"[TRUST BOUNDARY MAP] endpoints={len(map_endpoints)} "
                    f"id_params={','.join(map_id_params[:6]) or 'none'} "
                    f"secrets={len(map_secrets)} "
                    f"sample={', '.join(map_endpoints[:6])}"
                )
                internal_notes.append(trust_map_note)
                try:
                    self.memory.record_probe_outcome(
                        url, root_domain, self.program_handle,
                        action_name="surface_map", status="mapped",
                        note=f"endpoints={len(map_endpoints)}, id_params={len(map_id_params)}, secrets={len(map_secrets)}",
                    )
                except Exception:
                    pass
        resp_hdrs_ctx = {"Server": signal.get("server", ""), "Content-Type": signal.get("content_type", "")}
        if intel_hdrs.get("env_headers"):
            for entry in intel_hdrs["env_headers"][:4]:
                if ":" in entry:
                    hk, hv = entry.split(":", 1)
                    resp_hdrs_ctx[hk.strip()] = hv.strip()

        fb_hints = ""
        try:
            from ai.feedback_loop import (
                extract_feedback_signal_tags,
                format_feedback_hints,
                load_feedback_context_if_available,
            )
            sig_tags = extract_feedback_signal_tags(signals=signal, target_url=url)
            fb_ctx = load_feedback_context_if_available(
                root_domain=root_domain,
                signal_tags=sig_tags,
                feedback_store=self.feedback_store,
            )
            fb_hints = format_feedback_hints(
                fb_ctx.get("positive_exemplars"),
                fb_ctx.get("negative_lessons"),
                max_chars=800,
            )
        except Exception:
            fb_hints = ""

        context = TargetAssetContext(
            target_url=url,
            status_code=signal.get("status_code", 200),
            server_banner=signal.get("server", ""),
            response_headers=resp_hdrs_ctx,
            body_snippet=external_body,
            discovered_endpoints=merged_endpoints[:20],
            detected_tech=combined_tech,
            historical_bug_likelihood=0.8 if any(t in ["GraphQL", "Spring", "Node.js", "Django", "FastAPI"] for t in combined_tech) else 0.5,
            iteration_count=0,
            internal_context="\n".join(internal_notes),
            feedback_hints=fb_hints,
        )

        # 2. Base inference assessment
        try:
            handoff = self.client.analyze_asset(context)
        except Exception as e:
            log(f"[WARN] Base asset analysis failed for {url}: {e}")
            return None

        # 3. Check Allocation Strategy (Exploitation vs Exploration)
        if handoff.allocation_strategy == AllocationStrategy.EXPLOITATION:
            handoff = self._run_recursive_cycle(context, handoff)

        # 3b. Autonomous Tactical Execution & 3c. Autonomous Agent Loop
        def _execute_deep_phases():
            import common
            from ai.sanitization import redact_sensitive_text
            has_promising_barrier = (
                handoff.final_priority_score >= 6.5 or
                context.status_code in (401, 403) or
                any("admin" in f.lower() or "qa" in f.lower() or "403" in f.lower() for f in handoff.key_findings)
            )
            # Tactical successes are injected into the agent's context so its
            # investigation starts from verified discoveries (bypass URLs, PoC
            # curls) instead of re-deriving them from scratch.
            tactical_findings = []
            fuzz_gate = common.check_action_policy(
                "active_fuzz", program_handle=self.program_handle, target_url=url
            )
            if self.executor and has_promising_barrier and fuzz_gate.get("allowed"):
                try:
                    results = self.executor.execute_tactical_plan(
                        target_url=url,
                        signals=signal,
                        handoff=handoff,
                        program_handle=self.program_handle,
                        output_dir=self.outdir
                    )
                    if isinstance(results, (list, tuple)):
                        for res in results:
                            if getattr(res, "success", False):
                                entry = (f"[TACTICALLY VERIFIED] {getattr(res, 'action_type', '')} "
                                         f"on {getattr(res, 'target_url', url)}: {redact_sensitive_text(getattr(res, 'evidence', ''))}")
                                if getattr(res, "poc_curl", None):
                                    entry += f" | reproduce: {redact_sensitive_text(res.poc_curl)}"
                                tactical_findings.append(entry)
                except Exception as e:
                    log(f"[WARN] Tactical execution failed for {url}: {e}")

            if trust_map_note:
                tactical_findings.append(trust_map_note)

            has_interactive_surface = (
                len(map_endpoints) >= 3
                or (len(map_endpoints) >= 1 and len(map_id_params) >= 1)
                or len(map_secrets) >= 1
                or any("graphql" in ep.lower() for ep in map_endpoints)
                or bool(tactical_findings and any(t.startswith("[TACTICALLY VERIFIED]") for t in tactical_findings))
            )
            can_escalate_from_map = (
                has_interactive_surface
                and self._deep_escalation_count < self.max_deep_escalations_per_program
                and (
                    handoff.allocation_strategy == AllocationStrategy.EXPLORATION
                    or (handoff.final_priority_score >= 3.0 and (len(map_endpoints) >= 4 or len(map_secrets) >= 1))
                )
            )
            if self.agent and read_gate.get("allowed") and (
                handoff.final_priority_score >= DEEP_PRIORITY_THRESHOLD
                or handoff.allocation_strategy == AllocationStrategy.EXPLOITATION
                or can_escalate_from_map
            ):
                if can_escalate_from_map:
                    self._deep_escalation_count += 1
                eps_for_reasoner = map_endpoints or context.discovered_endpoints
                if eps_for_reasoner:
                    try:
                        from ai.rest_reasoner import infer_endpoints_and_hypotheses

                        rr = infer_endpoints_and_hypotheses(
                            base_url=url,
                            observed_endpoints=eps_for_reasoner,
                            tech_stack=combined_tech,
                            program_handle=self.program_handle,
                            program_intel=program_intel,
                            use_llm=False,
                            max_candidates=6,
                        )
                        for cand in (rr.get("candidates") or [])[:3]:
                            tactical_findings.append(
                                f"[REST/PROTOCOL HYPOTHESIS] {cand['method']} {cand['url']} ({cand['vuln_class']}): {cand['rationale']}"
                            )
                    except Exception:
                        pass
                try:
                    self.agent.run_agent_on_target(
                        target_url=url,
                        signals=signal,
                        existing_findings=handoff.key_findings + tactical_findings,
                        priority_score=handoff.final_priority_score,
                    )
                except Exception as e:
                    log(f"[WARN] Autonomous agent failed for {url}: {e}")

        if self.async_deep_dive and self._worker_pool:
            fut = self._worker_pool.submit(_execute_deep_phases)
            self._pending_futures.append(fut)
        else:
            _execute_deep_phases()

        # 4. Commit verified knowledge to persistent SQLite FTS5 memory store
        self.memory.store_asset_intel(
            target_url=url,
            root_domain=root_domain,
            program_handle=self.program_handle,
            status_code=context.status_code,
            server=context.server_banner or "",
            tech_stack=combined_tech,
            priority_score=handoff.final_priority_score,
            summary=handoff.summary,
            confidence=handoff.confidence_score,
            iteration_count=handoff.iteration_count,
            endpoints=context.discovered_endpoints
        )

        # 5. Log results to persistent ledger
        self._record_handoff(url, handoff)
        self.processed_urls.add(url)
        self._save_state()

        return handoff

    def _run_recursive_cycle(self, context: TargetAssetContext, initial_handoff: AIReconHandoff) -> AIReconHandoff:
        """Executes active feedback-driven recursive cycles using trigger flags and geometric decay."""
        current_handoff = initial_handoff
        accumulated_findings = list(initial_handoff.key_findings)
        base_priority = float(initial_handoff.final_priority_score)
        current_priority = base_priority

        for iteration in range(1, self.max_iterations + 1):
            if current_priority < 6.5:
                break  # Score decayed below threshold from previous cycle, halt recursion to save compute

            if not current_handoff.trigger_flags:
                break  # No trigger flags to execute

            # Execute active tools based on AI trigger flags
            cycle_tool_findings = []
            flag_ctx = {
                "program_handle": self.program_handle,
                "discovered_endpoints": list(context.discovered_endpoints),
                "tech_stack": list(context.detected_tech),
            }
            for flag in current_handoff.trigger_flags:
                flag_val = flag.value if hasattr(flag, "value") else str(flag)
                res = self.tools.execute_flag(flag_val, context.target_url, context=flag_ctx)
                if res.get("status") in ("success", "vulnerable"):
                    evidence = res.get("high_signal_evidence")
                    if evidence:
                        cycle_tool_findings.append(evidence)
                    for ep in res.get("discovered_endpoints", []):
                        if ep not in context.discovered_endpoints:
                            context.discovered_endpoints.append(ep)

            # Apply Geometric Decay using formula: Sn = S0 * (1 - delta)^n
            current_priority = apply_geometric_decay(
                base_priority=base_priority,
                iteration=iteration,
                delta=self.decay_delta
            )
            current_strategy = determine_strategy(current_priority)

            # Update context and handoff
            accumulated_findings.extend(cycle_tool_findings)
            current_handoff.iteration_count = iteration
            current_handoff.final_priority_score = round(current_priority, 3)
            current_handoff.allocation_strategy = current_strategy
            current_handoff.key_findings = accumulated_findings[:10]

            if cycle_tool_findings:
                current_handoff.summary += f" | Iteration {iteration} discovered: {'; '.join(cycle_tool_findings[:2])}"
                # Dynamically refresh trigger flags through AI client based on newly discovered findings
                if iteration < self.max_iterations and current_priority >= 6.5:
                    try:
                        context.iteration_count = iteration
                        updated_analysis = self.client.analyze_asset(context)
                        if updated_analysis and updated_analysis.trigger_flags:
                            current_handoff.trigger_flags = updated_analysis.trigger_flags
                    except Exception:
                        pass
            elif iteration > 1:
                # No new evidence produced in subsequent iteration; halt recursion
                break

        return current_handoff

    def _record_handoff(self, url: str, handoff: AIReconHandoff):
        """Appends redacted structured JSON to jsonl and formats readable insights into markdown."""
        import common
        from ai.sanitization import redact_sensitive_text
        safe_summary = redact_sensitive_text(handoff.summary)
        safe_findings = [redact_sensitive_text(kf) for kf in (handoff.key_findings or [])]
        safe_next = redact_sensitive_text(handoff.suggested_next_actions or "")
        finding_id = ""
        model_used = str(getattr(self.client, "last_used_model", "") or "")
        try:
            from ai.feedback_loop import compute_finding_id, normalize_vuln_class
            inferred_vc = normalize_vuln_class(
                " ".join(list(handoff.trigger_flags or []) + safe_findings + [safe_summary])
            )
            finding_id = compute_finding_id(self.program_handle, url, inferred_vc, kind="cog")
        except Exception:
            pass
        record = {
            "finding_id": finding_id,
            "target": url,
            "timestamp": now_iso(),
            "priority": handoff.final_priority_score,
            "strategy": handoff.allocation_strategy.value,
            "confidence": handoff.confidence_score,
            "iterations": handoff.iteration_count,
            "trigger_flags": handoff.trigger_flags,
            "model_used": model_used,
            "summary": safe_summary,
            "key_findings": safe_findings,
            "suggested_next_actions": safe_next,
        }

        # 1. JSONL ledger
        with open(self.handoffs_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        common.harden_permissions(self.handoffs_file)

        # 2. Markdown Executive Report
        is_new_report = not self.report_file.exists()
        with open(self.report_file, "a", encoding="utf-8") as f:
            if is_new_report:
                f.write(f"# AI Autonomous Cognitive Reconnaissance Report: @{self.program_handle}\n")
                f.write(f"*Generated: {now_iso()} | Framework: ArchRecon 2026 Engine*\n\n---\n\n")

            badge = "🔥 EXPLOITATION" if handoff.allocation_strategy == AllocationStrategy.EXPLOITATION else "🔍 EXPLORATION"
            f.write(f"### {badge} — `{url}`\n")
            f.write(f"- **Final Priority Score:** `{handoff.final_priority_score:.2f}/10` (Iterations: {handoff.iteration_count})\n")
            f.write(f"- **Confidence:** `{handoff.confidence_score}` | **Trigger Flags:** `{', '.join(handoff.trigger_flags)}`\n")
            f.write(f"- **Summary:** {safe_summary}\n")
            if safe_findings:
                f.write("- **High-Signal Findings:**\n")
                for kf in safe_findings:
                    f.write(f"  * {kf}\n")
            if safe_next:
                f.write(f"- **Tactical Next Actions:** *{safe_next}*\n")
            f.write("\n---\n\n")
        common.harden_permissions(self.report_file)

        # 3. Real-Time Telegram Alert for High-Value / Critical Assets
        # An asset MUST NOT be in DISCARD strategy or below 6.0 priority to trigger an alert
        if handoff.allocation_strategy == AllocationStrategy.DISCARD:
            return

        negative_indicators = ["no ", "zero ", "without ", "none ", "not "]
        has_critical = False
        for kf in handoff.key_findings:
            kf_lower = kf.lower()
            for kw in ["critical", "secret", "introspection enabled", "token"]:
                if kw in kf_lower:
                    is_negative = any(
                        f"{neg}{kw}" in kf_lower or f"{neg}discovered" in kf_lower or f"{neg}endpoints" in kf_lower
                        for neg in negative_indicators
                    )
                    if not is_negative:
                        has_critical = True
                        break
            if has_critical:
                break

        if handoff.final_priority_score >= 8.0 or (handoff.final_priority_score >= 6.0 and has_critical):
            self._dispatch_telegram_alert(url, handoff)

    def _dispatch_telegram_alert(self, url: str, handoff: AIReconHandoff):
        """Sends clean HTML alert to Telegram via common.tg."""
        try:
            import html
            import common
            esc_url = html.escape(url)
            esc_handle = html.escape(self.program_handle)
            esc_summary = html.escape(handoff.summary[:300])

            msg = (
                f"🚨 <b>ArchRecon AI Alert: High-Value Target Found</b>\n"
                f"🎯 <b>Target:</b> <code>{esc_url}</code>\n"
                f"🏢 <b>Program:</b> <code>@{esc_handle}</code>\n"
                f"⚡ <b>Priority Score:</b> <code>{handoff.final_priority_score:.2f}/10</code>\n"
                f"🏷️ <b>Strategy:</b> <code>{handoff.allocation_strategy.value}</code>\n"
                f"📝 <b>Summary:</b> {esc_summary}\n"
            )
            if handoff.key_findings:
                msg += "🔍 <b>Findings:</b>\n"
                for kf in handoff.key_findings[:3]:
                    msg += f"• <i>{html.escape(kf[:100])}</i>\n"
            if handoff.suggested_next_actions:
                msg += f"👉 <b>Action:</b> <code>{html.escape(handoff.suggested_next_actions[:150])}</code>"

            common.tg(msg)
        except Exception:
            pass
