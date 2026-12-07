from __future__ import annotations

import logging
from functools import lru_cache
from typing import TYPE_CHECKING, Any, cast

from django.conf import settings
from redis import Redis

from apps.accounts.domain import evaluate_lockout, evaluate_rate_limit
from config.errors import RateLimitError

if TYPE_CHECKING:
    from django.http import HttpRequest

logger = logging.getLogger(__name__)

_INCR_WITH_EXPIRE_LUA = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
local ttl = redis.call('TTL', KEYS[1])
return {current, ttl}
"""


@lru_cache(maxsize=4)
def _valkey_for_url(url: str) -> Redis:
    return Redis.from_url(url, decode_responses=False)


def get_valkey_client() -> Redis:
    """Return a Valkey client bound to the active VALKEY_URL setting."""
    return _valkey_for_url(settings.VALKEY_URL)


def extract_client_ip(request: HttpRequest) -> str:
    """Extract client IP, trusting proxy headers only when explicitly configured."""
    if getattr(settings, "TRUST_PROXY_HEADERS", False):
        forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR", "")
        first_hop = forwarded_for.split(",", 1)[0].strip()
        if first_hop:
            return first_hop
        real_ip = request.META.get("HTTP_X_REAL_IP", "").strip()
        if real_ip:
            return real_ip
    remote_addr = request.META.get("REMOTE_ADDR", "").strip()
    return remote_addr or "unidentified"


def record_counter_window(
    valkey: Redis,
    key: str,
    *,
    window_seconds: int,
) -> tuple[int, int]:
    """Atomically increment a fixed-window counter in Valkey and return (count, ttl)."""
    raw_result = cast(
        "list[Any]",
        valkey.eval(_INCR_WITH_EXPIRE_LUA, 1, key, str(window_seconds)),
    )
    return int(raw_result[0]), int(raw_result[1])


def check_rate_limit(
    valkey: Redis,
    key: str,
    *,
    limit: int,
    window_seconds: int,
) -> None:
    """Enforce atomic fixed-window rate limiting in Valkey."""
    count, ttl_seconds = record_counter_window(
        valkey,
        key,
        window_seconds=window_seconds,
    )
    decision = evaluate_rate_limit(
        count=count,
        ttl_seconds=ttl_seconds,
        limit=limit,
        window_seconds=window_seconds,
    )
    if not decision.allowed:
        logger.warning(
            "Rate limit exceeded",
            extra={
                "event": "auth.rate_limited",
                "rate_limit_key": key,
                "limit": limit,
                "retry_after": decision.retry_after,
            },
        )
        msg = (
            f"Rate limit exceeded for key '{key}': count={count}, "
            f"limit={limit}, retry_after={decision.retry_after}s."
        )
        raise RateLimitError(msg, retry_after=decision.retry_after)


def check_account_lockout(valkey: Redis, email_hash: str) -> None:
    """Reject login attempts while an account is temporarily locked out."""
    lock_ttl = int(cast("int", valkey.ttl(f"auth:lock:{email_hash}")))
    if lock_ttl > 0:
        logger.warning(
            "Login blocked due to active account lockout",
            extra={
                "event": "auth.login.locked",
                "email_hash": email_hash,
                "retry_after": lock_ttl,
            },
        )
        msg = f"Account '{email_hash}' is temporarily locked for {lock_ttl}s."
        raise RateLimitError(
            msg,
            retry_after=lock_ttl,
            public_detail="Too many failed login attempts. Try again later.",
        )


def record_login_failure(
    valkey: Redis,
    email_hash: str,
    *,
    threshold: int,
    duration_seconds: int,
) -> None:
    """Increment consecutive login failures and lock account at threshold."""
    failures, fail_ttl = record_counter_window(
        valkey,
        f"auth:fail:{email_hash}",
        window_seconds=duration_seconds,
    )
    lockout = evaluate_lockout(
        failures=failures,
        ttl_seconds=fail_ttl,
        threshold=threshold,
        duration_seconds=duration_seconds,
    )
    if lockout.should_lock:
        valkey.set(f"auth:lock:{email_hash}", b"1", ex=duration_seconds)
        logger.warning(
            "Account temporarily locked after failed login attempts",
            extra={
                "event": "auth.login.locked",
                "email_hash": email_hash,
                "failures": failures,
                "retry_after": lockout.retry_after,
            },
        )
        msg = (
            f"Account '{email_hash}' locked after {failures} failed attempts "
            f"(threshold={threshold})."
        )
        raise RateLimitError(
            msg,
            retry_after=lockout.retry_after,
            public_detail="Too many failed login attempts. Try again later.",
        )


def clear_login_failures(valkey: Redis, email_hash: str) -> None:
    """Clear login failure and lockout keys after successful authentication."""
    valkey.delete(f"auth:fail:{email_hash}", f"auth:lock:{email_hash}")
