"""Thread-safe pure-Python sliding-window rate limiter safe for Render 512 MB RAM free tier."""

from __future__ import annotations

import math
import os
import threading
import time
from collections import deque

from fastapi import Depends, HTTPException, Request, status

from ..models import User
from .security import get_current_user

AUTH_RATE_LIMIT = 10
REPORT_RATE_LIMIT = 20
DEFAULT_WINDOW_SECONDS = 60
MAX_TRACKED_KEYS = 5_000


class SlidingWindowRateLimiter:
    """In-memory per-key sliding-window counter with bounded memory pruning."""

    def __init__(self, max_keys: int = MAX_TRACKED_KEYS) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}
        self._max_keys = max_keys
        self._ops = 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
            self._ops = 0

    def _prune_stale(self, now: float, max_window: float) -> None:
        stale_keys = [
            key
            for key, bucket in self._hits.items()
            if not bucket or (now - bucket[-1]) >= max_window
        ]
        for key in stale_keys:
            self._hits.pop(key, None)

        if len(self._hits) > self._max_keys:
            overflow = len(self._hits) - self._max_keys
            oldest_keys = sorted(
                self._hits.keys(),
                key=lambda k: self._hits[k][-1] if self._hits[k] else 0.0,
            )[:overflow]
            for key in oldest_keys:
                self._hits.pop(key, None)

    def check(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Record a request if under limit; return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            self._ops += 1
            if self._ops % 200 == 0 or len(self._hits) > self._max_keys:
                self._prune_stale(now, float(window_seconds))

            bucket = self._hits.get(key)
            if bucket is None:
                bucket = deque()
                self._hits[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(1, int(math.ceil(window_seconds - (now - bucket[0]))))
                return False, retry_after

            bucket.append(now)
            return True, 0


_limiter = SlidingWindowRateLimiter()


def reset_rate_limiter() -> None:
    """Clear all in-memory rate-limit counters (intended for deterministic pytest isolation)."""
    _limiter.reset()


def get_client_ip(request: Request) -> str:
    """Extract client IP safely behind reverse proxies, falling back to request.client.host."""
    xff = (request.headers.get("x-forwarded-for") or "").strip()
    if xff:
        parts = [part.strip() for part in xff.split(",") if part.strip()]
        if parts:
            try:
                trusted_hops = max(1, int(os.getenv("TRUSTED_PROXY_HOPS", "1")))
            except ValueError:
                trusted_hops = 1
            idx = max(0, len(parts) - trusted_hops)
            return parts[idx]
    if request.client and request.client.host:
        return str(request.client.host)
    return "unknown"


def enforce_rate_limit(key: str, *, limit: int, window_seconds: int = DEFAULT_WINDOW_SECONDS) -> None:
    """Enforce rate limit unless ZERORISK_DISABLE_RATE_LIMIT=1 is set explicitly."""
    if os.getenv("ZERORISK_DISABLE_RATE_LIMIT") == "1":
        return
    allowed, retry_after = _limiter.check(key=key, limit=limit, window_seconds=window_seconds)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded. Retry in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )


def limit_auth_by_ip(request: Request) -> None:
    """Limit generic auth attempts to 10 requests per 60 seconds per IP."""
    ip = get_client_ip(request)
    enforce_rate_limit(f"auth:{ip}", limit=AUTH_RATE_LIMIT, window_seconds=DEFAULT_WINDOW_SECONDS)


def limit_auth_login_by_ip(request: Request) -> None:
    """Limit login attempts to 10 requests per 60 seconds per IP in an isolated bucket."""
    ip = get_client_ip(request)
    enforce_rate_limit(f"auth_login:{ip}", limit=AUTH_RATE_LIMIT, window_seconds=DEFAULT_WINDOW_SECONDS)


def limit_auth_register_by_ip(request: Request) -> None:
    """Limit registration attempts to 10 requests per 60 seconds per IP in an isolated bucket."""
    ip = get_client_ip(request)
    enforce_rate_limit(
        f"auth_register:{ip}",
        limit=AUTH_RATE_LIMIT,
        window_seconds=DEFAULT_WINDOW_SECONDS,
    )


def limit_reports_by_user(current_user: User = Depends(get_current_user)) -> User:
    """Limit report submissions and quick scans to 20 requests per 60 seconds per user."""
    enforce_rate_limit(
        f"reports:{current_user.id}",
        limit=REPORT_RATE_LIMIT,
        window_seconds=DEFAULT_WINDOW_SECONDS,
    )
    return current_user
