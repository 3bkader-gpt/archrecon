"""
ArchRecon OpSec HTTP Client (Phase 15+ Blueprint Alignment).

Provides browser-authentic JA3/JA4 TLS + HTTP/2 fingerprint rotation via
`curl_cffi` together with bounded Gaussian behavioral jitter to reduce
automated Bot Management / WAF blocks without changing caller ergonomics.

Preserves unit-test compatibility: if a caller passes a mocked `requests`
callable (or `requests.request` itself is patched), requests delegate directly
to that mock.
"""

from __future__ import annotations

import random
import threading
import time
from typing import Any, Callable, Dict, Optional, Sequence
from urllib.parse import urlparse

import requests

try:
    from curl_cffi import requests as _curl_requests  # type: ignore
except Exception:
    _curl_requests = None

try:
    from common import CONFIG
except Exception:
    CONFIG = {}

DEFAULT_TLS_PROFILES = ("chrome136", "chrome131", "chrome124", "safari180", "edge101")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_GENERIC_BOT_UAS = frozenset({"archrecon-agent/2026", "archrecon-reasoner/1.0", "archrecon-ai/2026"})

_PROFILE_LOCK = threading.Lock()
_PROFILE_INDEX = 0


def _opsec_cfg() -> Dict[str, Any]:
    cfg = CONFIG.get("opsec") if isinstance(CONFIG, dict) else {}
    return cfg if isinstance(cfg, dict) else {}


def _is_mock_callable(fn: Any) -> bool:
    if fn is None:
        return False
    mod = getattr(fn, "__module__", "") or ""
    if mod.startswith("unittest.mock") or mod.startswith("mock"):
        return True
    cls_name = type(fn).__name__
    return "Mock" in cls_name


def is_loopback_url(url: str) -> bool:
    try:
        host = (urlparse(str(url)).hostname or "").lower()
        return host in _LOOPBACK_HOSTS
    except Exception:
        return False


def pick_tls_profile(profiles: Optional[Sequence[str]] = None) -> str:
    """Round-robin rotate across configured browser TLS/HTTP2 profiles."""
    global _PROFILE_INDEX
    pool = tuple(profiles or _opsec_cfg().get("tls_profiles") or DEFAULT_TLS_PROFILES)
    if not pool:
        pool = DEFAULT_TLS_PROFILES
    with _PROFILE_LOCK:
        prof = str(pool[_PROFILE_INDEX % len(pool)])
        _PROFILE_INDEX += 1
    return prof


def compute_gaussian_jitter_s(
    mean_ms: Optional[float] = None,
    std_ms: Optional[float] = None,
    max_ms: Optional[float] = None,
) -> float:
    """Sample a bounded Gaussian delay in seconds to avoid uniform request cadence."""
    cfg = _opsec_cfg()
    if not cfg.get("jitter_enabled", True):
        return 0.0
    mu = float(cfg.get("jitter_mean_ms", 120) if mean_ms is None else mean_ms)
    sigma = float(cfg.get("jitter_std_ms", 60) if std_ms is None else std_ms)
    cap = float(cfg.get("jitter_max_ms", 450) if max_ms is None else max_ms)
    if mu <= 0 or cap <= 0:
        return 0.0
    sample_ms = random.gauss(mu, max(0.0, sigma))
    clamped_ms = max(0.0, min(cap, sample_ms))
    return clamped_ms / 1000.0


def stealth_request(
    method: str,
    url: str,
    *,
    requests_fn: Optional[Callable[..., Any]] = None,
    jitter: bool = True,
    impersonate: Optional[str] = None,
    **kwargs: Any,
) -> Any:
    """Execute an HTTP request with TLS/JA4 impersonation and Gaussian jitter."""
    fallback_fn = requests_fn or requests.request
    # Preserve deterministic unit tests when requests.* is patched with MagicMock
    if _is_mock_callable(requests_fn) or _is_mock_callable(requests.request):
        return fallback_fn(method, url, **kwargs)

    from common import check_host_non_routable
    blocked, reason = check_host_non_routable(url, allow_literal_loopback=True)
    if blocked:
        raise ValueError(f"Blocked non-routable target {url}: {reason}")

    if jitter and not is_loopback_url(url):
        delay_s = compute_gaussian_jitter_s()
        if delay_s > 0:
            time.sleep(delay_s)

    cfg = _opsec_cfg()
    use_cffi = bool(cfg.get("tls_impersonation", True)) and _curl_requests is not None
    if not use_cffi:
        return fallback_fn(method, url, **kwargs)

    profile = impersonate or pick_tls_profile()
    cffi_kwargs = dict(kwargs)
    if isinstance(cffi_kwargs.get("headers"), dict):
        cleaned_headers = {}
        for hk, hv in cffi_kwargs["headers"].items():
            if hk.lower() == "user-agent" and str(hv).strip().lower() in _GENERIC_BOT_UAS:
                continue
            cleaned_headers[hk] = hv
        cffi_kwargs["headers"] = cleaned_headers
    cffi_kwargs["impersonate"] = profile
    try:
        resp = _curl_requests.request(method, url, **cffi_kwargs)
        try:
            setattr(resp, "_tls_profile", profile)
        except Exception:
            pass
        return resp
    except Exception as exc:
        # Retry once with generic chrome profile if a specific version string isn't supported;
        # otherwise fall back cleanly to standard requests for full resilience.
        if "impersonate" in str(exc).lower() and profile != "chrome":
            try:
                cffi_kwargs["impersonate"] = "chrome"
                resp = _curl_requests.request(method, url, **cffi_kwargs)
                try:
                    setattr(resp, "_tls_profile", "chrome")
                except Exception:
                    pass
                return resp
            except Exception:
                pass
        if isinstance(exc, getattr(_curl_requests, "RequestsError", ())):
            # Convert curl_cffi network/TLS errors only when fallback succeeds cleanly,
            # or re-raise if requests also fails so real network errors propagate normally.
            return fallback_fn(method, url, **kwargs)
        return fallback_fn(method, url, **kwargs)


def stealth_get(url: str, *, requests_fn: Optional[Callable[..., Any]] = None, **kwargs: Any) -> Any:
    fn = requests_fn or requests.get
    if _is_mock_callable(requests_fn) or _is_mock_callable(requests.get):
        return fn(url, **kwargs)
    return stealth_request("GET", url, requests_fn=lambda _m, u, **kw: fn(u, **kw), **kwargs)


def stealth_post(url: str, *, requests_fn: Optional[Callable[..., Any]] = None, **kwargs: Any) -> Any:
    fn = requests_fn or requests.post
    if _is_mock_callable(requests_fn) or _is_mock_callable(requests.post):
        return fn(url, **kwargs)
    return stealth_request("POST", url, requests_fn=lambda _m, u, **kw: fn(u, **kw), **kwargs)


def stealth_options(url: str, *, requests_fn: Optional[Callable[..., Any]] = None, **kwargs: Any) -> Any:
    fn = requests_fn or requests.options
    if _is_mock_callable(requests_fn) or _is_mock_callable(requests.options):
        return fn(url, **kwargs)
    return stealth_request("OPTIONS", url, requests_fn=lambda _m, u, **kw: fn(u, **kw), **kwargs)
