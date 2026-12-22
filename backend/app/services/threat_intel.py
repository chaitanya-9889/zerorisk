"""Cloud-safe Layer 3 threat intelligence: public phishing feeds, crt.sh CT fallback, and DOM audit."""

from __future__ import annotations

import ipaddress
import json
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from .url_intel import BRAND_OFFICIAL_DOMAINS, URL_SHORTENERS

THREAT_FEEDS: dict[str, str] = {
    "openphish": "https://openphish.com/feed.txt",
    "phishunt": "https://phishunt.io/feed.txt",
}
FEED_CACHE_TTL_SECONDS = 6 * 60 * 60
FEED_FAILURE_BACKOFF_SECONDS = 5 * 60
FEED_TIMEOUT_SECONDS = 2.5
MAX_LINES_PER_FEED = 10_000

CT_LOG_URL_TEMPLATE = "https://crt.sh/?q={domain}&output=json"
CT_CACHE_TTL_SECONDS = 24 * 60 * 60
CT_FAILURE_BACKOFF_SECONDS = 5 * 60
CT_CACHE_MAX_ENTRIES = 500
CT_TIMEOUT_SECONDS = 2.5

# Exclude multi-tenant hosting/shortener hosts from coarse domain-wide matches (exact URL still matches).
SHARED_HOST_EXCLUSIONS: frozenset[str] = frozenset(
    {
        *URL_SHORTENERS,
        *(dom for targets in BRAND_OFFICIAL_DOMAINS.values() for dom in targets),
        "sites.google.com",
        "docs.google.com",
        "drive.google.com",
        "forms.gle",
        "github.io",
        "githubusercontent.com",
        "gitlab.io",
        "pages.dev",
        "workers.dev",
        "vercel.app",
        "netlify.app",
        "herokuapp.com",
        "blogspot.com",
        "wordpress.com",
        "weebly.com",
        "wixsite.com",
        "s3.amazonaws.com",
        "storage.googleapis.com",
        "firebasestorage.googleapis.com",
        "azurewebsites.net",
        "web.app",
        "firebaseapp.com",
        "linktr.ee",
        "canva.com",
    }
)


class _FeedEntry:
    __slots__ = ("urls", "domains", "expires_at", "last_failed")

    def __init__(self) -> None:
        self.urls: set[str] = set()
        self.domains: set[str] = set()
        self.expires_at: float = 0.0
        self.last_failed: bool = False


_FEED_LOCK = threading.Lock()
_FEED_CACHE: dict[str, _FeedEntry] = {name: _FeedEntry() for name in THREAT_FEEDS}

_CT_LOCK = threading.Lock()
_CT_CACHE: OrderedDict[str, tuple[float, dict[str, Any] | None, bool]] = OrderedDict()

_THREAD_STATE = threading.local()


def reset_threat_intel_failures() -> None:
    """Clear per-thread Layer 3 failure markers before evaluating a new scan."""
    _THREAD_STATE.feed_failed = False
    _THREAD_STATE.ct_failed = False


def consume_last_feed_failed() -> bool:
    """Return and clear whether the latest check_threat_feeds call suffered a fetch failure."""
    val = bool(getattr(_THREAD_STATE, "feed_failed", False))
    _THREAD_STATE.feed_failed = False
    return val


def consume_last_ct_failed() -> bool:
    """Return and clear whether the latest lookup_ct_certificate_age call failed or timed out."""
    val = bool(getattr(_THREAD_STATE, "ct_failed", False))
    _THREAD_STATE.ct_failed = False
    return val


def clear_threat_intel_caches() -> None:
    """Clear in-memory threat feed and CT caches (primarily for deterministic unit tests)."""
    with _FEED_LOCK:
        for entry in _FEED_CACHE.values():
            entry.urls.clear()
            entry.domains.clear()
            entry.expires_at = 0.0
            entry.last_failed = False
    with _CT_LOCK:
        _CT_CACHE.clear()
    reset_threat_intel_failures()


def _normalize_feed_url(raw_url: str) -> tuple[str | None, str | None]:
    """Return (canonical_url, canonical_host) or (None, None) for malformed lines."""
    cleaned = (raw_url or "").strip()
    if not cleaned or cleaned.startswith("#"):
        return None, None

    parseable = cleaned if "://" in cleaned else f"http://{cleaned}"
    try:
        parsed = urlsplit(parseable)
    except ValueError:
        return None, None

    scheme = (parsed.scheme or "http").lower()
    if scheme not in ("http", "https"):
        return None, None

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or any(ch.isspace() for ch in host):
        return None, None
    canonical_host = host[4:] if host.startswith("www.") else host

    path = parsed.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    canonical_url = f"{scheme}://{canonical_host}{path}{query}"
    return canonical_url, canonical_host


def _is_shared_platform_host(host: str) -> bool:
    return host in SHARED_HOST_EXCLUSIONS or any(
        host.endswith(f".{suffix}") for suffix in SHARED_HOST_EXCLUSIONS
    )


def _fetch_single_feed(feed_name: str, feed_url: str) -> tuple[set[str], set[str]] | None:
    """Fetch and parse up to MAX_LINES_PER_FEED entries with a strict 2.5s timeout."""
    try:
        with httpx.Client(timeout=FEED_TIMEOUT_SECONDS, follow_redirects=True) as client:
            response = client.get(feed_url)
        if response.status_code != 200:
            return None
        urls: set[str] = set()
        domains: set[str] = set()
        parsed_count = 0
        for line in response.text.splitlines():
            if parsed_count >= MAX_LINES_PER_FEED:
                break
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parsed_count += 1
            norm_url, norm_host = _normalize_feed_url(stripped)
            if norm_url:
                urls.add(norm_url)
                if norm_url.startswith("https://"):
                    urls.add("http://" + norm_url[8:])
                elif norm_url.startswith("http://"):
                    urls.add("https://" + norm_url[7:])
            if norm_host and not _is_shared_platform_host(norm_host):
                domains.add(norm_host)
        return urls, domains
    except (httpx.HTTPError, ValueError, OSError):
        return None


def _ensure_feed_loaded(feed_name: str, feed_url: str) -> tuple[set[str], set[str], bool]:
    now = time.monotonic()
    with _FEED_LOCK:
        entry = _FEED_CACHE[feed_name]
        if now < entry.expires_at:
            return set(entry.urls), set(entry.domains), entry.last_failed

    fetched = _fetch_single_feed(feed_name, feed_url)
    with _FEED_LOCK:
        entry = _FEED_CACHE[feed_name]
        if fetched is not None:
            urls, domains = fetched
            entry.urls = urls
            entry.domains = domains
            entry.expires_at = time.monotonic() + FEED_CACHE_TTL_SECONDS
            entry.last_failed = False
        else:
            # Retain any stale cached entries and back off briefly so outage never stalls scans.
            entry.expires_at = time.monotonic() + FEED_FAILURE_BACKOFF_SECONDS
            entry.last_failed = True
        return set(entry.urls), set(entry.domains), entry.last_failed


def check_threat_feeds(url: str) -> dict[str, Any]:
    """Check a URL against cached OpenPhish and PhishUnt feeds without crashing on errors."""
    _THREAD_STATE.feed_failed = False
    norm_url, norm_host = _normalize_feed_url(url)
    if not norm_url and not norm_host:
        return {"matched": False, "sources": [], "match_type": None}

    exact_sources: list[str] = []
    domain_sources: list[str] = []
    any_failed = False

    for feed_name, feed_url in THREAT_FEEDS.items():
        urls, domains, failed = _ensure_feed_loaded(feed_name, feed_url)
        if failed:
            any_failed = True
        if norm_url and norm_url in urls:
            exact_sources.append(feed_name)
        elif norm_host and norm_host in domains:
            domain_sources.append(feed_name)

    _THREAD_STATE.feed_failed = any_failed

    if exact_sources:
        return {
            "matched": True,
            "sources": exact_sources + [s for s in domain_sources if s not in exact_sources],
            "match_type": "exact_url",
        }
    if domain_sources:
        return {
            "matched": True,
            "sources": domain_sources,
            "match_type": "domain",
        }
    return {"matched": False, "sources": [], "match_type": None}


def _parse_ct_timestamp(raw_ts: Any) -> datetime | None:
    if not isinstance(raw_ts, str):
        return None
    cleaned = raw_ts.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def lookup_ct_certificate_age(domain: str) -> dict[str, Any] | None:
    """Query crt.sh Certificate Transparency JSON for earliest cert age (24h cache, 2.5s timeout)."""
    _THREAD_STATE.ct_failed = False
    _, norm_host = _normalize_feed_url(domain)
    if not norm_host:
        return None

    try:
        ipaddress.ip_address(norm_host)
        return None
    except ValueError:
        pass

    now = time.monotonic()
    with _CT_LOCK:
        cached = _CT_CACHE.get(norm_host)
        if cached is not None:
            expires_at, cached_val, cached_failed = cached
            if now < expires_at:
                _CT_CACHE.move_to_end(norm_host)
                _THREAD_STATE.ct_failed = cached_failed
                return dict(cached_val) if cached_val is not None else None
            _CT_CACHE.pop(norm_host, None)

    result: dict[str, Any] | None = None
    ttl = CT_CACHE_TTL_SECONDS
    failed = False

    try:
        endpoint = CT_LOG_URL_TEMPLATE.format(domain=quote(norm_host, safe=""))
        with httpx.Client(timeout=CT_TIMEOUT_SECONDS, follow_redirects=True) as client:
            response = client.get(endpoint)
        if response.status_code != 200:
            ttl = CT_FAILURE_BACKOFF_SECONDS
            failed = True
        else:
            payload = response.json()
            if isinstance(payload, list) and payload:
                earliest_dt: datetime | None = None
                earliest_issuer = "Unknown CA"
                for row in payload[:200]:
                    if not isinstance(row, dict):
                        continue
                    dt = _parse_ct_timestamp(row.get("not_before"))
                    if dt is None:
                        continue
                    if earliest_dt is None or dt < earliest_dt:
                        earliest_dt = dt
                        raw_issuer = str(row.get("issuer_name") or "").strip()
                        earliest_issuer = raw_issuer[:200] if raw_issuer else "Unknown CA"

                if earliest_dt is not None:
                    now_dt = datetime.now(timezone.utc)
                    age_days = max(0, (now_dt - earliest_dt).days)
                    result = {
                        "domain": norm_host,
                        "cert_age_days": age_days,
                        "earliest_not_before": earliest_dt.isoformat(),
                        "issuer_name": earliest_issuer,
                    }
    except (httpx.HTTPError, json.JSONDecodeError, ValueError, TypeError, OSError):
        ttl = CT_FAILURE_BACKOFF_SECONDS
        result = None
        failed = True

    _THREAD_STATE.ct_failed = failed
    with _CT_LOCK:
        _CT_CACHE[norm_host] = (
            time.monotonic() + ttl,
            dict(result) if result is not None else None,
            failed,
        )
        _CT_CACHE.move_to_end(norm_host)
        while len(_CT_CACHE) > CT_CACHE_MAX_ENTRIES:
            _CT_CACHE.popitem(last=False)

    return dict(result) if result is not None else None


def build_layer3_threat_feature(threat_result: dict[str, Any]) -> dict[str, Any] | None:
    """Build RiskFeature payload dictionary when a URL matches public threat intelligence feeds."""
    if not threat_result or not threat_result.get("matched"):
        return None
    sources = threat_result.get("sources") or []
    match_type = threat_result.get("match_type") or "domain"
    sources_str = ", ".join(str(s) for s in sources) if sources else "threat_feed"
    return {
        "feature_name": "threat_feed_match",
        "feature_value": f"{sources_str} ({match_type})"[:255],
        "impact_score": 0.95,
        "description": (
            f"Matched active phishing intelligence feed(s): {sources_str} ({match_type})."
        ),
    }


def build_ct_feature(ct_info: dict[str, Any] | None) -> tuple[dict[str, Any] | None, float]:
    """Convert crt.sh Certificate Transparency age into an explainable signal and score adjustment."""
    if not ct_info:
        return None, 0.0
    age_days = int(ct_info.get("cert_age_days", 0))
    issuer = str(ct_info.get("issuer_name") or "Unknown CA")[:80]
    if age_days <= 14:
        return (
            {
                "feature_name": "ct_new_certificate",
                "feature_value": f"{age_days} days",
                "impact_score": 0.75,
                "description": (
                    f"Certificate Transparency log shows first TLS cert issued {age_days} day(s) "
                    f"ago while WHOIS is redacted/unavailable (Issuer: {issuer})."
                ),
            },
            20.0,
        )
    if age_days >= 365:
        return (
            {
                "feature_name": "ct_established_certificate",
                "feature_value": f"{age_days} days",
                "impact_score": -0.25,
                "description": (
                    f"Certificate Transparency log shows established TLS history spanning "
                    f"{age_days} day(s) (Issuer: {issuer})."
                ),
            },
            0.0,
        )
    return None, 0.0


def evaluate_dom_signals(dom_signals: dict[str, Any] | None) -> tuple[list[dict[str, Any]], float]:
    """Convert read-only Chrome extension DOM audit flags into risk features and score boost."""
    if not isinstance(dom_signals, dict) or not dom_signals:
        return [], 0.0

    features: list[dict[str, Any]] = []
    score_boost = 0.0

    cross_dom = dom_signals.get("cross_domain_password_form")
    if cross_dom is True or (isinstance(cross_dom, int) and not isinstance(cross_dom, bool) and cross_dom > 0):
        target = str(dom_signals.get("cross_domain_form_target") or "External domain").strip()
        score_boost += 30.0
        features.append(
            {
                "feature_name": "cross_domain_password_form",
                "feature_value": target[:255],
                "impact_score": 0.9,
                "description": (
                    f"Password input posts credentials to external domain '{target}', indicating "
                    "credential harvesting risk."
                ),
            }
        )

    prompt_inj = dom_signals.get("hidden_prompt_injection")
    if prompt_inj is True or (isinstance(prompt_inj, int) and not isinstance(prompt_inj, bool) and prompt_inj > 0):
        score_boost += 25.0
        features.append(
            {
                "feature_name": "hidden_prompt_injection",
                "feature_value": "Detected",
                "impact_score": 0.8,
                "description": (
                    "Hidden or zero-opacity DOM text contains prompt-injection instructions "
                    "attempting to subvert automated inspection."
                ),
            }
        )

    hidden_iframes = dom_signals.get("suspicious_hidden_iframes")
    iframe_active = False
    iframe_val = "Detected"
    if isinstance(hidden_iframes, bool):
        iframe_active = hidden_iframes
    elif isinstance(hidden_iframes, (int, float)) and hidden_iframes > 0:
        iframe_active = True
        iframe_val = f"{int(hidden_iframes)} hidden iframe(s)"
    if iframe_active:
        score_boost += 15.0
        features.append(
            {
                "feature_name": "suspicious_hidden_iframes",
                "feature_value": iframe_val[:255],
                "impact_score": 0.55,
                "description": (
                    "Page contains hidden or zero-dimension cross-origin iframe elements."
                ),
            }
        )

    ctx_blocked = dom_signals.get("context_menu_or_paste_blocked")
    if ctx_blocked is True or (isinstance(ctx_blocked, int) and not isinstance(ctx_blocked, bool) and ctx_blocked > 0):
        score_boost += 10.0
        features.append(
            {
                "feature_name": "context_menu_or_paste_blocked",
                "feature_value": "Blocked",
                "impact_score": 0.4,
                "description": (
                    "Page scripts disable right-click context menus or clipboard paste on inputs."
                ),
            }
        )

    return features, score_boost
