"""
ArchRecon Multi-Protocol & REST Convention Hypothesis Engine (Phase 14).

Infers undocumented endpoints, protocol siblings, BOLA/multi-tenant mutations,
GraphQL aliasing/batching, gRPC/JSON-RPC surfaces, webhook SSRF sinks, and
OAuth/SSO edge cases from observed URLs, JS artifacts, and program intel.

Combines deterministic structural heuristics with CognitiveClient creative
reasoning (gracefully falling back to deterministic inference if offline).
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests

from ai.sanitization import robust_extract_json
from ai.stealth_http import stealth_request
from common import check_action_policy, is_host_in_program_scope, load_program_record


_VERSION_RE = re.compile(r"(/v)([1-9]\d*)(/)", re.I)
_NUMERIC_ID_RE = re.compile(r"(?<=/)\d+(?=/|$)")
_UUID_RE = re.compile(
    r"(?<=/)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)",
    re.I,
)

_PRIVILEGE_PREFIXES = ("/internal", "/admin", "/staff", "/support", "/private", "/manage")
_CRUD_SIBLING_SUFFIXES = ("export", "bulk", "batch", "me", "current", "search", "audit", "history")
_WEBHOOK_TOKENS = ("webhook", "callback", "hook", "import", "fetch", "proxy", "redirect", "preview", "render", "pdf")
_OAUTH_TOKENS = ("oauth", "oidc", "sso", "saml", "authorize", "callback", "token", "invite", "magic")
_TENANT_TOKENS = ("tenant", "org", "organization", "workspace", "team", "account", "company", "project")


def _extract_path(item: Any) -> str:
    if isinstance(item, dict):
        raw = str(item.get("path") or item.get("url") or item.get("endpoint") or "").strip()
    else:
        raw = str(item or "").strip()
    if not raw:
        return ""
    if raw.startswith("http://") or raw.startswith("https://"):
        parsed = urlparse(raw)
        return parsed.path or "/"
    return raw if raw.startswith("/") else "/" + raw


def _deterministic_candidates(
    base_url: str,
    observed_endpoints: List[Any],
    js_artifacts: Optional[List[str]] = None,
    tech_stack: Optional[List[str]] = None,
    max_candidates: int = 25,
) -> List[Dict[str, Any]]:
    candidates: List[Dict[str, Any]] = []
    seen = set()

    def _add(
        path_or_url: str,
        method: str,
        protocol: str,
        vuln_class: str,
        rationale: str,
        confidence: float,
        payload_hint: Any = None,
    ) -> None:
        norm_path = _extract_path(path_or_url)
        key = (method.upper(), norm_path, vuln_class)
        if key in seen:
            return
        seen.add(key)
        full_url = urljoin(base_url.rstrip("/") + "/", norm_path.lstrip("/"))
        candidates.append(
            {
                "endpoint": norm_path,
                "url": full_url,
                "method": method.upper(),
                "protocol": protocol,
                "vuln_class": vuln_class,
                "rationale": rationale,
                "confidence": round(confidence, 2),
                "source": "deterministic_reasoner",
                "payload_hint": payload_hint,
            }
        )

    observed_paths = [p for p in (_extract_path(x) for x in (observed_endpoints or [])) if p]
    tech_low = " ".join(str(t).lower() for t in (tech_stack or []))
    js_low = " ".join(str(j).lower()[:400] for j in (js_artifacts or []))
    combined_ctx = f"{tech_low} {js_low} {' '.join(p.lower() for p in observed_paths)}"

    for path in observed_paths[:30]:
        low = path.lower()

        # 1. API Version Downgrade / Upgrade siblings
        m_ver = _VERSION_RE.search(path)
        if m_ver:
            ver_num = int(m_ver.group(2))
            for alt in sorted({1, max(1, ver_num - 1), ver_num + 1}):
                if alt != ver_num:
                    alt_path = _VERSION_RE.sub(rf"\g<1>{alt}\g<3>", path, count=1)
                    _add(
                        alt_path,
                        "GET",
                        "rest",
                        "api_version_shadow",
                        f"Sibling API version v{alt} derived from observed v{ver_num} endpoint; legacy versions often skip newer authz checks.",
                        0.74 if alt < ver_num else 0.58,
                    )

        # 2. Numeric/UUID BOLA/IDOR + adjacent/tenant swap hints
        if _NUMERIC_ID_RE.search(path):
            m_num = _NUMERIC_ID_RE.search(path)
            orig_id = int(m_num.group(0))
            adj = max(1, orig_id - 1) if orig_id > 1 else orig_id + 1
            adj_path = _NUMERIC_ID_RE.sub(str(adj), path, count=1)
            _add(
                adj_path,
                "GET",
                "rest",
                "idor_bola",
                f"Adjacent object identifier ({orig_id} -> {adj}) to check missing object-level authorization.",
                0.78,
            )
            _add(
                adj_path,
                "PATCH",
                "rest",
                "idor_write_bola",
                f"Test write/mutation authorization on sibling object ID {adj}.",
                0.72,
            )
        elif _UUID_RE.search(path):
            _add(
                path,
                "GET",
                "rest",
                "idor_uuid_cross_account",
                "UUID resource path detected; compare access across session_a vs session_b to verify object ownership check.",
                0.70,
            )

        # 3. Privilege-boundary sibling prefixes (/api/... -> /api/internal/..., /admin/...)
        if low.startswith("/api/"):
            tail = path[4:]
            for priv in _PRIVILEGE_PREFIXES[:3]:
                if priv not in low:
                    _add(
                        f"/api{priv}{tail}",
                        "GET",
                        "rest",
                        "privilege_route_exposure",
                        f"Inferred privileged/internal namespace `{priv}` for API resource `{path}`.",
                        0.61,
                    )
        # 4. CRUD / export / bulk siblings on collection endpoints
        stripped = path.rstrip("/")
        if stripped and not _NUMERIC_ID_RE.search(stripped) and not _UUID_RE.search(stripped):
            for suffix in _CRUD_SIBLING_SUFFIXES[:4]:
                if not stripped.lower().endswith("/" + suffix):
                    _add(
                        f"{stripped}/{suffix}",
                        "POST" if suffix in ("bulk", "batch") else "GET",
                        "rest",
                        "hidden_rest_action",
                        f"Convention sibling `{suffix}` on resource `{stripped}` (bulk export/mass assignment/impersonation surface).",
                        0.59,
                    )

        # 5. Multi-tenant & Role-escalation tokens
        if any(tok in low for tok in _TENANT_TOKENS):
            _add(
                path,
                "POST",
                "rest",
                "tenant_isolation_bypass",
                f"Multi-tenant resource `{path}`: test cross-tenant `tenant_id`/`org_id`/`workspace_id` header or JSON body override.",
                0.76,
                payload_hint={"swap_fields": ["tenant_id", "org_id", "workspace_id", "account_id"]},
            )

        # 6. Webhook / SSRF sinks
        if any(tok in low for tok in _WEBHOOK_TOKENS):
            _add(
                path,
                "POST",
                "webhook",
                "ssrf_callback_probe",
                f"Callback/fetch-oriented endpoint `{path}`: candidate for out-of-band / metadata / URL-parser differential analysis.",
                0.75,
            )

        # 7. OAuth / SSO / Invite workflows
        if any(tok in low for tok in _OAUTH_TOKENS):
            _add(
                path,
                "GET",
                "oauth",
                "oauth_sso_flow_flaw",
                f"Identity/OAuth route `{path}`: inspect redirect_uri validation, state binding, and tenant/domain claim checks.",
                0.73,
            )

    # 8. Protocol-level candidates (GraphQL, gRPC, JSON-RPC, WebSocket)
    if "graphql" in combined_ctx or "/gql" in combined_ctx:
        gql_path = next((p for p in observed_paths if "graphql" in p.lower() or "/gql" in p.lower()), "/graphql")
        _add(
            gql_path,
            "POST",
            "graphql",
            "graphql_batch_aliasing",
            "GraphQL surface detected: test query aliasing/batching rate-limit bypass, field suggestions on invalid field names, and auth on mutations.",
            0.79,
            payload_hint=[
                {"query": "query { __schema { types { name } } }"},
                [{"query": "{ __typename }"}, {"query": "{ __typename }"}],
            ],
        )

    if any(k in combined_ctx for k in ("grpc", "protobuf", "application/grpc")):
        _add(
            "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
            "POST",
            "grpc",
            "grpc_reflection_exposure",
            "gRPC/Protobuf indicators observed: check unauthenticated gRPC reflection or gRPC-Web gateway exposure.",
            0.66,
        )

    if any(k in combined_ctx for k in ("jsonrpc", "json-rpc", "rpc")):
        rpc_path = next((p for p in observed_paths if "rpc" in p.lower()), "/rpc")
        _add(
            rpc_path,
            "POST",
            "jsonrpc",
            "jsonrpc_method_enum_batch",
            "RPC indicators detected: probe `system.listMethods` and JSON-RPC batch array execution.",
            0.67,
            payload_hint={"jsonrpc": "2.0", "method": "system.listMethods", "id": 1},
        )

    if any(k in combined_ctx for k in ("websocket", "socket.io", "wss://", "ws://")):
        _add(
            "/socket.io/?EIO=4&transport=polling",
            "GET",
            "websocket",
            "websocket_cswsh_auth",
            "Real-time socket surface observed: check Origin enforcement and handshake token validation.",
            0.64,
        )

    candidates.sort(key=lambda c: c["confidence"], reverse=True)
    return candidates[:max_candidates]


def _llm_enrich_hypotheses(
    base_url: str,
    observed_endpoints: List[Any],
    js_artifacts: Optional[List[str]],
    tech_stack: Optional[List[str]],
    program_intel: Optional[Dict[str, Any]],
    deterministic: List[Dict[str, Any]],
    client: Any = None,
) -> List[Dict[str, Any]]:
    try:
        if client is None:
            from ai.cognitive_client import CognitiveClient

            client = CognitiveClient()
        runtime = client.get_tier_runtime("deep")
        api_key = runtime.get("api_key") or client.key_pool.get_key()
        if not api_key:
            return []
    except Exception:
        return []

    intel_hint = ""
    if isinstance(program_intel, dict) and program_intel:
        top_tags = program_intel.get("accepted_vuln_classes") or program_intel.get("top_vuln_tags") or []
        intel_hint = f"\nProgram Hacktivity Intel: accepted_classes={top_tags}, bounty_hint={program_intel.get('avg_bounty', 'unknown')}"

    sys_prompt = (
        "You are an elite security researcher performing open-ended protocol & API convention inference.\n"
        "Given observed endpoints, JS snippets, tech stack, and program intel, hypothesize hidden sibling endpoints,\n"
        "multi-step business logic flaws, cross-protocol abuses (REST/GraphQL/gRPC/JSON-RPC/WebSocket/OAuth/Webhooks),\n"
        "and authorization edge cases. Return ONLY valid JSON:\n"
        '{"hypotheses": [{"endpoint": "/path", "method": "GET|POST|PUT|PATCH|DELETE", '
        '"protocol": "rest|graphql|grpc|jsonrpc|websocket|oauth|webhook", '
        '"vuln_class": "short_snake_case", "rationale": "...", "confidence": 0.0-1.0, '
        '"suggested_workflow": [{"method": "POST", "url_or_path": "/...", "body": {}}]}]}'
    )
    user_prompt = (
        f"Base URL: {base_url}\n"
        f"Tech stack: {tech_stack or []}\n"
        f"Observed endpoints (sample): {observed_endpoints[:35]}\n"
        f"JS snippets (sample): {(js_artifacts or [])[:8]}\n"
        f"Deterministic seeds already generated: {[c['endpoint'] for c in deterministic[:10]]}"
        f"{intel_hint}\n"
        "Propose up to 10 creative, non-obvious hypotheses or multi-step attacks."
    )

    prev_ep = getattr(client, "_active_endpoint_url", None)
    try:
        client._active_endpoint_url = runtime["base_url"]
        model = (runtime.get("models") or [client.primary_model])[0]
        raw = client._stream_completion(model=model, system_text=sys_prompt, user_text=user_prompt, api_key=api_key)
        parsed = robust_extract_json(raw or "")
    except Exception:
        return []
    finally:
        client._active_endpoint_url = prev_ep

    out: List[Dict[str, Any]] = []
    for item in (parsed.get("hypotheses") or []):
        if not isinstance(item, dict):
            continue
        ep = _extract_path(item.get("endpoint") or item.get("url") or "")
        if not ep:
            continue
        out.append(
            {
                "endpoint": ep,
                "url": urljoin(base_url.rstrip("/") + "/", ep.lstrip("/")),
                "method": str(item.get("method") or "GET").upper(),
                "protocol": str(item.get("protocol") or "rest").lower(),
                "vuln_class": str(item.get("vuln_class") or "custom_logic").lower(),
                "rationale": str(item.get("rationale") or "")[:400],
                "confidence": max(0.1, min(0.99, float(item.get("confidence", 0.65) or 0.65))),
                "suggested_workflow": item.get("suggested_workflow") or [],
                "source": "llm_creative_reasoner",
            }
        )
    return out


def infer_endpoints_and_hypotheses(
    base_url: str,
    observed_endpoints: Optional[List[Any]] = None,
    js_artifacts: Optional[List[str]] = None,
    tech_stack: Optional[List[str]] = None,
    program_handle: str = "",
    program_intel: Optional[Dict[str, Any]] = None,
    use_llm: bool = True,
    max_candidates: int = 25,
    verify_live: bool = False,
    client: Any = None,
) -> Dict[str, Any]:
    """
    Generate open-ended REST, GraphQL, RPC, Webhook, OAuth, and BOLA hypotheses.
    Strictly enforces scope & policy before any live network check.
    """
    base_url = (base_url or "").strip()
    if not base_url:
        return {"ok": False, "error": "base_url required", "candidates": []}

    parsed_base = urlparse(base_url)
    host = (parsed_base.hostname or "").lower()
    if program_handle and host:
        prog_rec = load_program_record(program_handle)
        if prog_rec:
            in_scope, scope_reason = is_host_in_program_scope(base_url, prog_rec)
            if not in_scope:
                return {
                    "ok": False,
                    "blocked": True,
                    "reason": scope_reason or f"host_out_of_scope:{host}",
                    "program_handle": program_handle,
                    "candidates": [],
                }

    gate = check_action_policy("deepdive_read", program_handle=program_handle or None, target_url=base_url)
    if not gate.get("allowed"):
        return {
            "ok": False,
            "blocked": True,
            "reason": gate.get("reason", "blocked_by_policy"),
            "policy": gate,
            "candidates": [],
        }

    observed_list = list(observed_endpoints or [])
    det = _deterministic_candidates(
        base_url=base_url,
        observed_endpoints=observed_list,
        js_artifacts=js_artifacts,
        tech_stack=tech_stack,
        max_candidates=max_candidates,
    )
    llm_cands: List[Dict[str, Any]] = []
    if use_llm:
        llm_cands = _llm_enrich_hypotheses(
            base_url=base_url,
            observed_endpoints=observed_list,
            js_artifacts=js_artifacts,
            tech_stack=tech_stack,
            program_intel=program_intel,
            deterministic=det,
            client=client,
        )

    merged: List[Dict[str, Any]] = []
    seen = set()
    for item in llm_cands + det:
        key = (item["method"], item["endpoint"], item["vuln_class"])
        if key in seen:
            continue
        seen.add(key)
        merged.append(item)
        if len(merged) >= max_candidates:
            break

    live_checks: List[Dict[str, Any]] = []
    if verify_live and merged:
        wf_gate = check_action_policy("workflow_probe", program_handle=program_handle or None, target_url=base_url)
        if wf_gate.get("allowed"):
            eff_rps = float(wf_gate.get("effective_rps") or 3.0)
            delay = max(0.35, 1.0 / max(eff_rps, 0.2))
            for idx, cand in enumerate(merged[:6]):
                if cand["method"] not in ("GET", "HEAD", "OPTIONS"):
                    continue
                if idx > 0:
                    time.sleep(delay)
                try:
                    resp = stealth_request(
                        cand["method"],
                        cand["url"],
                        requests_fn=requests.request,
                        timeout=8,
                        allow_redirects=False,
                        headers={"User-Agent": "ArchRecon-Reasoner/1.0"},
                    )
                    cand["live_status"] = resp.status_code
                    cand["live_length"] = len(resp.content or b"")
                    live_checks.append(
                        {
                            "url": cand["url"],
                            "method": cand["method"],
                            "status": resp.status_code,
                            "length": cand["live_length"],
                        }
                    )
                except Exception as exc:
                    cand["live_error"] = str(exc)[:120]
        else:
            return {
                "ok": True,
                "base_url": base_url,
                "program_handle": program_handle,
                "policy": wf_gate,
                "live_probed": False,
                "live_reason": wf_gate.get("reason"),
                "candidates": merged,
                "llm_count": len(llm_cands),
                "deterministic_count": len(det),
            }

    return {
        "ok": True,
        "base_url": base_url,
        "program_handle": program_handle,
        "policy": gate,
        "live_probed": bool(live_checks),
        "live_checks": live_checks,
        "candidates": merged,
        "llm_count": len(llm_cands),
        "deterministic_count": len(det),
    }
