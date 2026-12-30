"""Redis-backed fixed-window rate limiting.

Fails closed (HTTP 503) when Redis is unreachable so sensitive endpoints
(login, registration, scans) are never left unprotected.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import redis

from .config import get_settings
from .errors import ApiError

_client: redis.Redis | None = None


def _redis() -> redis.Redis:
    global _client
    if _client is None:
        _client = redis.Redis.from_url(
            get_settings().redis_url,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
    return _client


def reset_redis_client() -> None:
    global _client
    _client = None


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    reset_after: int


def check_rate_limit(scope: str, identifier: str, *, limit: int, window_seconds: int) -> RateLimitResult:
    settings = get_settings()
    if not settings.rate_limit_enabled:
        return RateLimitResult(True, limit, limit, 0)
    digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:32]
    key = f"codeshield:rl:{scope}:{digest}"
    try:
        client = _redis()
        pipe = client.pipeline()
        pipe.incr(key)
        pipe.ttl(key)
        count, ttl = pipe.execute()
        if ttl is None or ttl < 0:
            client.expire(key, window_seconds)
            ttl = window_seconds
    except redis.RedisError as exc:
        raise ApiError(
            503,
            "rate_limit_unavailable",
            "Rate limiting is temporarily unavailable. Please retry shortly.",
        ) from exc
    remaining = max(0, limit - int(count))
    return RateLimitResult(int(count) <= limit, limit, remaining, max(1, int(ttl)))


def enforce_rate_limit(scope: str, identifier: str, *, limit: int, window_seconds: int) -> RateLimitResult:
    result = check_rate_limit(scope, identifier, limit=limit, window_seconds=window_seconds)
    if not result.allowed:
        raise ApiError(
            429,
            "rate_limit_exceeded",
            "Too many requests. Please slow down and try again later.",
            headers={
                "Retry-After": str(result.reset_after),
                "X-RateLimit-Limit": str(result.limit),
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(result.reset_after),
            },
        )
    return result
