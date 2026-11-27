"""Fixed-window rate limiting on top of the Django cache."""

import hashlib

from django.core.cache import cache


def hit(key: str, *, limit: int, window_seconds: int) -> bool:
    """Count one attempt for *key*. Return ``True`` while the caller is within *limit*."""
    cache_key = "ratelimit:" + hashlib.sha256(key.encode()).hexdigest()
    if cache.add(cache_key, 1, timeout=window_seconds):
        return True
    try:
        count = cache.incr(cache_key)
    except ValueError:  # expired between add() and incr()
        cache.set(cache_key, 1, timeout=window_seconds)
        return True
    return count <= limit
