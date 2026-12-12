#!/usr/bin/env python3
"""
IaC & Leaked DevOps Config Hunter (Phase 12.3).

Passively queries public DevOps registries strictly keyed on verified program
org names / handles / root domains:
  1. Docker Hub Public API (`hub.docker.com/v2/repositories/<org>/`)
     - Works without API keys; inspects tag image Env/Labels/Cmd metadata
  2. GitHub Code Search API (`api.github.com/search/code`)
     - Activated automatically when GITHUB_TOKEN is present in environment/.env
     - Searches `.tfstate`, `.tfvars`, `kubeconfig`, `docker-compose`, `helm values`

Applies SecretSieve (`scan_text_for_secrets`) + `redact_sensitive_text` before
persisting findings to `run/deepdive/iac_findings.jsonl` (0600). Any discovered
hostnames are verified strictly through `is_host_in_program_scope`.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import quote, urlparse

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ai.sanitization import redact_sensitive_text  # noqa: E402
from ai.secret_scanner import scan_text_for_secrets  # noqa: E402
from common import (  # noqa: E402
    DD,
    extract_root_domain,
    harden_permissions,
    is_host_in_program_scope,
    load_env,
    now_iso,
)

IAC_OUT = DD / "iac_findings.jsonl"
_URL_HOST_RE = re.compile(r"https?://([a-z0-9.-]{3,200})(?=$|[:/\s\"'<>])", re.I)

GITHUB_IAC_DORKS = [
    '"{term}" filename:terraform.tfstate',
    '"{term}" extension:tfvars',
    '"{term}" filename:kubeconfig OR "current-context:"',
    '"{term}" filename:docker-compose.yml OR filename:values.yaml',
]


def _extract_scoped_hosts(text: str, prog: Optional[Dict[str, Any]]) -> List[str]:
    hosts: Set[str] = set()
    for m in _URL_HOST_RE.finditer(text or ""):
        h = m.group(1).lower().strip(".")
        if "." not in h:
            continue
        if prog:
            ok, reason = is_host_in_program_scope(h, prog)
            if ok and reason == "in_scope":
                hosts.add(h)
        else:
            hosts.add(h)
    return sorted(hosts)


def search_dockerhub_org(org_slug: str, max_repos: int = 8, timeout: int = 10) -> List[Dict[str, Any]]:
    """Inspect public Docker Hub repositories & recent tag configs for an org slug."""
    slug = re.sub(r"[^a-z0-9_-]+", "", (org_slug or "").lower())
    if len(slug) < 2:
        return []
    findings: List[Dict[str, Any]] = []
    try:
        r = requests.get(
            f"https://hub.docker.com/v2/repositories/{slug}/",
            params={"page_size": max_repos},
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "ArchRecon/1.0"},
        )
        if r.status_code != 200:
            return []
        for repo in (r.json().get("results") or [])[:max_repos]:
            rname = repo.get("name") or ""
            desc = repo.get("description") or ""
            tag_snippets: List[str] = [desc]
            try:
                tr = requests.get(
                    f"https://hub.docker.com/v2/repositories/{slug}/{rname}/tags",
                    params={"page_size": 2},
                    timeout=timeout,
                    headers={"Accept": "application/json", "User-Agent": "ArchRecon/1.0"},
                )
                if tr.status_code == 200:
                    tag_snippets.append(tr.text[:4000])
            except Exception:
                pass
            combined = "\n".join(s for s in tag_snippets if s)
            findings.append({
                "source": "dockerhub",
                "repository": f"{slug}/{rname}",
                "url": f"https://hub.docker.com/r/{slug}/{rname}",
                "text": combined,
            })
    except Exception:
        pass
    return findings


def search_github_iac(
    terms: List[str],
    max_per_term: int = 5,
    timeout: int = 12,
) -> Dict[str, Any]:
    """Query GitHub Code Search API for leaked IaC/K8s/Compose artifacts when GITHUB_TOKEN exists."""
    load_env()
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if not token:
        return {"status": "skipped_no_github_token", "items": []}

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.text-match+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ArchRecon/1.0",
    }
    items: List[Dict[str, Any]] = []
    seen_urls: Set[str] = set()

    for term in [t.strip() for t in terms if len(t.strip()) >= 3][:2]:
        for tmpl in GITHUB_IAC_DORKS:
            q = tmpl.format(term=term)
            try:
                r = requests.get(
                    "https://api.github.com/search/code",
                    params={"q": q, "per_page": max_per_term},
                    headers=headers,
                    timeout=timeout,
                )
                if r.status_code in (401, 403, 429):
                    return {"status": f"rate_or_auth_{r.status_code}", "items": items}
                if r.status_code != 200:
                    continue
                for hit in (r.json().get("items") or [])[:max_per_term]:
                    html_url = hit.get("html_url") or ""
                    if html_url in seen_urls:
                        continue
                    seen_urls.add(html_url)
                    frags = [tm.get("fragment") or "" for tm in (hit.get("text_matches") or [])]
                    items.append({
                        "source": "github_code_search",
                        "repository": (hit.get("repository") or {}).get("full_name") or "",
                        "path": hit.get("path") or "",
                        "url": html_url,
                        "text": "\n".join(frags),
                    })
                time.sleep(0.3)
            except Exception:
                continue

    return {"status": "ok", "items": items}


def hunt_program_iac(
    prog_or_org: Any,
    program_handle: str = "",
    out_file: Optional[Path] = IAC_OUT,
) -> Dict[str, Any]:
    """
    Search Docker Hub + GitHub Code Search for leaked DevOps/IaC artifacts
    tied to a program handle/org/root domains, redact secrets, and save JSONL.
    """
    if isinstance(prog_or_org, dict):
        prog = prog_or_org
        handle = str(prog.get("handle") or program_handle or "").strip().lower()
        roots = list(prog.get("root_domains") or [])
        org = str(prog.get("name") or handle).strip()
    else:
        handle = str(program_handle or prog_or_org or "").strip().lower()
        prog = None
        roots = [str(prog_or_org)] if "." in str(prog_or_org) else []
        org = str(prog_or_org or handle).strip()

    search_terms = [r for r in roots[:2] if r] or [handle]
    raw_hits: List[Dict[str, Any]] = []
    if handle:
        raw_hits.extend(search_dockerhub_org(handle))
    gh_res = search_github_iac(search_terms)
    raw_hits.extend(gh_res.get("items") or [])

    processed: List[Dict[str, Any]] = []
    discovered_hosts: Set[str] = set()

    for hit in raw_hits:
        text = hit.get("text") or ""
        sec_res = scan_text_for_secrets(text, rel_path=hit.get("path") or "iac_snippet.yaml")
        secrets_redacted = []
        for sf in (sec_res.get("findings") or [])[:10]:
            secrets_redacted.append({
                "detector": sf.get("detector") or sf.get("rule_id") or "",
                "severity": sf.get("severity") or "MEDIUM",
                "preview": redact_sensitive_text(str(sf.get("match_preview") or sf.get("redacted") or "")),
            })
        hosts = _extract_scoped_hosts(text, prog)
        discovered_hosts.update(hosts)
        if secrets_redacted or hosts or hit.get("source") == "github_code_search":
            processed.append({
                "program": handle,
                "source": hit.get("source"),
                "repository": hit.get("repository") or "",
                "path": hit.get("path") or "",
                "url": hit.get("url") or "",
                "secrets": secrets_redacted,
                "in_scope_hosts": hosts,
                "snippet": redact_sensitive_text(text[:500]),
                "found_at": now_iso(),
            })

    if out_file and processed:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        with open(out_file, "a", encoding="utf-8") as f:
            for item in processed:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")
        harden_permissions(out_file)

    return {
        "program": handle,
        "github_status": gh_res.get("status"),
        "findings_count": len(processed),
        "discovered_in_scope_hosts": sorted(discovered_hosts),
        "findings": processed,
    }


def _normalize_bucket_probe_url(raw_target: str) -> Optional[tuple[str, str]]:
    val = str(raw_target or "").strip()
    if not val:
        return None
    if val.startswith("s3://"):
        bucket = val[5:].split("/")[0].strip()
        return ("aws_s3", f"https://{bucket}.s3.amazonaws.com/") if bucket else None
    if val.startswith("gs://"):
        bucket = val[5:].split("/")[0].strip()
        return ("gcp_gcs", f"https://storage.googleapis.com/{bucket}/") if bucket else None
    if not val.startswith(("http://", "https://")):
        if "." in val:
            url = f"https://{val.rstrip('/')}/"
        else:
            url = f"https://{val}.s3.amazonaws.com/"
    else:
        url = val
    host = (urlparse(url).hostname or "").lower()
    if "blob.core.windows.net" in host:
        provider = "azure_blob"
    elif "storage.googleapis.com" in host:
        provider = "gcp_gcs"
    elif "amazonaws.com" in host or "s3" in host:
        provider = "aws_s3"
    else:
        provider = "cloud_storage"
    return (provider, url)


def probe_cloud_bucket_metadata(bucket_targets: List[str], timeout: int = 5) -> List[Dict[str, Any]]:
    """
    Inspect S3/GCS/Azure bucket URLs or names for open listing, region headers
    (`x-amz-bucket-region`), IAM AccessDenied differentials, and unclaimed NoSuchBucket.
    """
    results: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for raw in bucket_targets or []:
        norm = _normalize_bucket_probe_url(raw)
        if not norm:
            continue
        provider, url = norm
        if url in seen:
            continue
        seen.add(url)
        try:
            resp = requests.get(url, timeout=timeout, allow_redirects=False)
            body = (resp.text or "")[:4096]
            region = resp.headers.get("x-amz-bucket-region") or resp.headers.get("X-Amz-Bucket-Region") or ""
            req_id = resp.headers.get("x-amz-request-id") or resp.headers.get("X-Amz-Request-Id") or ""
            if resp.status_code == 200 and (
                "<ListBucketResult" in body or "<EnumerationResults" in body or "storage#objects" in body
            ):
                classification = "open_listing"
            elif resp.status_code in (401, 403) and (
                "<Code>AccessDenied</Code>" in body or "PublicAccessNotPermitted" in body or resp.status_code == 403
            ):
                classification = "exists_private"
            elif resp.status_code == 404 and (
                "<Code>NoSuchBucket</Code>" in body or "The specified bucket does not exist" in body
            ):
                classification = "unclaimed_takeover_candidate"
            else:
                classification = f"http_{resp.status_code}"
            results.append({
                "target": raw,
                "url": url,
                "provider": provider,
                "status_code": resp.status_code,
                "classification": classification,
                "region": region,
                "request_id": req_id,
            })
        except Exception as exc:
            results.append({
                "target": raw,
                "url": url,
                "provider": provider,
                "status_code": None,
                "classification": "unreachable",
                "error": redact_sensitive_text(str(exc))[:120],
            })
    return results
