#!/usr/bin/env python3
"""
Postman Public Workspace & Collection v2.0/v2.1 Hunter (Phase 13.1).

Passively searches Postman public workspaces/collections matching a program
handle, org name, or root domains, extracts full API routes, HTTP methods,
query/body templates, headers, and environment defaults, redacts all sensitive
values, checks scope via `is_host_in_program_scope`, persists
`run/deepdive/postman_findings.jsonl` (0600), and ingests endpoints into
`MemoryStore`.
"""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ai.sanitization import redact_sensitive_text  # noqa: E402
from common import (  # noqa: E402
    CONFIG,
    DD,
    extract_root_domain,
    harden_permissions,
    is_host_in_program_scope,
    now_iso,
)

POSTMAN_OUT = DD / "postman_findings.jsonl"
_VAR_RE = re.compile(r"\{\{([a-zA-Z0-9_.-]+)\}\}")
_SENSITIVE_HDR_RE = re.compile(r"(auth|token|key|secret|cookie|session|password|bearer)", re.I)


def _resolve_postman_vars(text: str, env_map: Dict[str, str]) -> str:
    if not text:
        return ""

    def _sub(match: re.Match) -> str:
        k = match.group(1)
        val = env_map.get(k) or env_map.get(k.lower())
        return val if val else match.group(0)

    return _VAR_RE.sub(_sub, str(text))


def _extract_raw_url(url_obj: Any, env_map: Dict[str, str]) -> str:
    if isinstance(url_obj, str):
        return _resolve_postman_vars(url_obj.strip(), env_map)
    if not isinstance(url_obj, dict):
        return ""
    if url_obj.get("raw"):
        return _resolve_postman_vars(str(url_obj["raw"]).strip(), env_map)
    proto = str(url_obj.get("protocol") or "https")
    host_parts = url_obj.get("host") or []
    host = ".".join(str(h) for h in host_parts) if isinstance(host_parts, list) else str(host_parts)
    path_parts = url_obj.get("path") or []
    path = "/".join(str(p) for p in path_parts) if isinstance(path_parts, list) else str(path_parts)
    built = f"{proto}://{host}/{path}" if host else f"/{path}"
    return _resolve_postman_vars(built, env_map)


def parse_postman_collection(
    collection_json: Dict[str, Any],
    env_vars: Optional[Dict[str, str]] = None,
    prog: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Recursively parse a Postman v2.0/v2.1 collection JSON into structured,
    redacted API endpoint templates filtered by scope when `prog` is supplied.
    """
    info = collection_json.get("info") or {}
    col_name = str(info.get("name") or collection_json.get("name") or "postman-collection").strip()

    env_map: Dict[str, str] = {}
    for var in collection_json.get("variable") or []:
        if isinstance(var, dict) and var.get("key") and var.get("value") is not None:
            k = str(var["key"]).strip()
            env_map[k] = str(var["value"]).strip()
            env_map[k.lower()] = str(var["value"]).strip()
    if env_vars:
        for k, v in env_vars.items():
            env_map[str(k)] = str(v)
            env_map[str(k).lower()] = str(v)

    endpoints: List[Dict[str, Any]] = []

    def _walk(items: List[Any], folder_prefix: str = "") -> None:
        for it in items or []:
            if not isinstance(it, dict):
                continue
            name = str(it.get("name") or "").strip()
            full_name = f"{folder_prefix}/{name}".strip("/") if folder_prefix else name
            if "item" in it and isinstance(it["item"], list):
                _walk(it["item"], full_name)
                continue
            req = it.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method") or "GET").upper()
            raw_url = _extract_raw_url(req.get("url"), env_map)
            if not raw_url:
                continue

            parsed_u = urlparse(raw_url if "://" in raw_url else f"https://placeholder.local{raw_url if raw_url.startswith('/') else '/' + raw_url}")
            host = (parsed_u.hostname or "").lower()
            is_placeholder = host in ("", "placeholder.local") or "{{" in raw_url
            if prog and not is_placeholder:
                ok, reason = is_host_in_program_scope(host, prog)
                if not ok or reason != "in_scope":
                    continue

            headers_out: Dict[str, str] = {}
            for hdr in req.get("header") or []:
                if not isinstance(hdr, dict) or hdr.get("disabled"):
                    continue
                hk = str(hdr.get("key") or "").strip()
                hv = str(hdr.get("value") or "").strip()
                if hk:
                    headers_out[hk] = "<REDACTED>" if _SENSITIVE_HDR_RE.search(hk) else redact_sensitive_text(hv)

            query_params: List[str] = []
            url_obj = req.get("url")
            if isinstance(url_obj, dict):
                for qp in url_obj.get("query") or []:
                    if isinstance(qp, dict) and qp.get("key"):
                        query_params.append(str(qp["key"]))

            body_keys: List[str] = []
            body_preview = ""
            body_obj = req.get("body") or {}
            if isinstance(body_obj, dict):
                raw_body = str(body_obj.get("raw") or "")
                if raw_body:
                    body_preview = redact_sensitive_text(raw_body[:300])
                    try:
                        jb = json.loads(raw_body)
                        if isinstance(jb, dict):
                            body_keys = sorted(str(k) for k in jb.keys())[:25]
                    except Exception:
                        pass
                for key_field in ("urlencoded", "formdata"):
                    for item in body_obj.get(key_field) or []:
                        if isinstance(item, dict) and item.get("key"):
                            body_keys.append(str(item["key"]))

            endpoints.append({
                "name": full_name,
                "collection": col_name,
                "method": method,
                "url": redact_sensitive_text(raw_url),
                "path": parsed_u.path or "/",
                "headers": headers_out,
                "query_params": sorted(set(query_params))[:25],
                "body_keys": sorted(set(body_keys))[:25],
                "body_preview": body_preview,
            })

    _walk(collection_json.get("item") or [])
    return {
        "collection_name": col_name,
        "endpoints_count": len(endpoints),
        "endpoints": endpoints,
    }


def search_postman_public_api(query: str, max_results: int = 5, timeout: int = 12) -> List[Dict[str, Any]]:
    """Query Postman public workspace/collection search endpoint cleanly."""
    q = (query or "").strip()
    if len(q) < 3:
        return []
    payload = {
        "service": "search",
        "method": "POST",
        "path": "/search-all",
        "body": {
            "queryText": q,
            "queryIndices": ["runtime.collection"],
            "size": max_results,
            "from": 0,
            "mergeEntities": True,
        },
    }
    try:
        resp = requests.post(
            "https://www.postman.com/_api/ws/proxy",
            json=payload,
            timeout=timeout,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "ArchRecon/1.0",
            },
        )
        if resp.status_code != 200:
            return []
        data = resp.json().get("data") or []
        results: List[Dict[str, Any]] = []
        for entry in data[:max_results]:
            doc = entry.get("document") or entry
            cid = str(doc.get("id") or doc.get("uid") or "").strip()
            cname = str(doc.get("name") or "").strip()
            if cid:
                results.append({"id": cid, "name": cname, "publisher": str(doc.get("publisherName") or "")})
        return results
    except Exception:
        return []


def fetch_postman_collection_json(collection_id: str, timeout: int = 12) -> Optional[Dict[str, Any]]:
    """Fetch public Postman collection JSON by ID/UID."""
    if not collection_id:
        return None
    for url in (
        f"https://www.postman.com/collections/{collection_id}",
        f"https://api.getpostman.com/collections/{collection_id}",
    ):
        try:
            r = requests.get(url, timeout=timeout, headers={"Accept": "application/json", "User-Agent": "ArchRecon/1.0"})
            if r.status_code == 200 and r.text.lstrip().startswith("{"):
                data = r.json()
                return data.get("collection") if isinstance(data.get("collection"), dict) else data
        except Exception:
            continue
    return None


def hunt_postman_workspaces(
    query: str,
    prog: Optional[Dict[str, Any]] = None,
    program_handle: str = "",
    max_collections: Optional[int] = None,
    out_file: Optional[Path] = POSTMAN_OUT,
    memory_db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Search Postman public workspaces matching `query`, parse in-scope API collections,
    persist redacted `postman_findings.jsonl`, and ingest endpoints into `MemoryStore`.
    """
    pm_cfg = CONFIG.get("postman", {})
    cap = int(max_collections or pm_cfg.get("max_collections_per_program", 5))
    handle = str((prog or {}).get("handle") or program_handle or query or "").strip().lower()

    hits = search_postman_public_api(query, max_results=cap)
    all_endpoints: List[Dict[str, Any]] = []
    parsed_collections: List[str] = []

    for h in hits[:cap]:
        col_json = fetch_postman_collection_json(h["id"])
        if not col_json:
            continue
        parsed = parse_postman_collection(col_json, prog=prog)
        if parsed["endpoints"]:
            parsed_collections.append(parsed["collection_name"])
            for ep in parsed["endpoints"]:
                all_endpoints.append({
                    "program": handle,
                    "collection_id": h["id"],
                    **ep,
                    "found_at": now_iso(),
                })
        time.sleep(0.4)

    if out_file and all_endpoints:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        with open(out_file, "a", encoding="utf-8") as f:
            for item in all_endpoints:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")
        harden_permissions(out_file)

    # Ingest discovered routes into MemoryStore cleanly
    if all_endpoints:
        try:
            from ai.memory_store import MemoryStore
            store = MemoryStore(db_path=memory_db_path)
            roots = (prog or {}).get("root_domains") or []
            default_root = roots[0] if roots else (extract_root_domain(query) if "." in query else handle)
            for ep in all_endpoints[:40]:
                ep_url = ep["url"]
                rd = extract_root_domain(ep_url) if "://" in ep_url and "{{" not in ep_url else default_root
                if not rd:
                    continue
                target_url = ep_url if ep_url.startswith(("http://", "https://")) and "{{" not in ep_url else f"https://{rd}"
                store.store_asset_intel(
                    target_url=target_url,
                    root_domain=rd,
                    program_handle=handle or "unknown",
                    summary=f"Postman collection endpoint ({ep['collection']}): {ep['method']} {ep['path']}",
                    endpoints=[f"{ep['method']} {ep['path']}"],
                )
        except Exception:
            pass

    return {
        "query": query,
        "program": handle,
        "collections_checked": len(hits[:cap]),
        "collections_matched": parsed_collections,
        "endpoints_count": len(all_endpoints),
        "endpoints": all_endpoints[:60],
    }
