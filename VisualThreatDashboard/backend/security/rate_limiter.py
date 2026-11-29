"""
Sliding window rate limiter for API endpoints and login throttling.
"""

import time
from collections import defaultdict
from typing import Dict, List, Tuple
from fastapi import HTTPException, Request, status

from ..config import settings


class SlidingWindowRateLimiter:
    def __init__(self):
        # key -> list of timestamps
        self._requests: Dict[str, List[float]] = defaultdict(list)

    def is_rate_limited(self, key: str, max_requests: int, window_seconds: int = 60) -> Tuple[bool, int]:
        """
        Check if key has exceeded max_requests in the window_seconds time frame.
        Returns (is_limited, retry_after_seconds).
        """
        now = time.time()
        cutoff = now - window_seconds

        # Clean old timestamps
        timestamps = [t for t in self._requests[key] if t > cutoff]
        self._requests[key] = timestamps

        if len(timestamps) >= max_requests:
            oldest = timestamps[0]
            retry_after = int(oldest + window_seconds - now) + 1
            return True, max(retry_after, 1)

        self._requests[key].append(now)
        return False, 0


rate_limiter = SlidingWindowRateLimiter()


def check_rate_limit(request: Request, key_prefix: str, max_requests: int, window_seconds: int = 60):
    """FastAPI helper to enforce rate limiting based on client IP or user identity."""
    client_ip = request.client.host if request.client else "unknown"
    key = f"{key_prefix}:{client_ip}"

    limited, retry_after = rate_limiter.is_rate_limited(key, max_requests, window_seconds)
    if limited:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )
