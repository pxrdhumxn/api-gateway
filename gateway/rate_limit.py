"""Atomic Redis rate limiting (per-minute) and daily UTC quota enforcement.

Counting policy:
- Every authenticated, authorized, method-allowed request counts 1 unit against
  both the per-minute limit and daily UTC quota — including cache hits and
  upstream 4xx/5xx/timeout responses.
- Requests rejected BEFORE the limit check (404, 401, 403, 405, 400, 413) do not
  consume quota.
- Requests rejected BY the limit check (429) do NOT increment counters further.
- If Redis is unreachable, this limiter fails closed (raises
  ``RateLimiterUnavailable`` -> gateway returns HTTP 503).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from redis.exceptions import RedisError

from .redis_client import get_redis_client

# KEYS[1] = per-minute counter key
# KEYS[2] = daily UTC counter key
# ARGV[1] = per-minute limit
# ARGV[2] = daily quota
# ARGV[3] = minute key TTL (seconds)
# ARGV[4] = daily key TTL (seconds)
# Returns: {allowed (1/0), reason_code (0=ok, 1=minute, 2=daily), min_count, day_count}
_ATOMIC_CHECK_AND_INCR_LUA = """
local min_key = KEYS[1]
local day_key = KEYS[2]
local min_limit = tonumber(ARGV[1])
local day_limit = tonumber(ARGV[2])
local min_ttl = tonumber(ARGV[3])
local day_ttl = tonumber(ARGV[4])

local min_count = tonumber(redis.call('GET', min_key) or '0')
local day_count = tonumber(redis.call('GET', day_key) or '0')

if min_count >= min_limit then
    return {0, 1, min_count, day_count}
end

if day_count >= day_limit then
    return {0, 2, min_count, day_count}
end

min_count = redis.call('INCR', min_key)
if min_count == 1 then
    redis.call('EXPIRE', min_key, min_ttl)
end

day_count = redis.call('INCR', day_key)
if day_count == 1 then
    redis.call('EXPIRE', day_key, day_ttl)
end

return {1, 0, min_count, day_count}
"""


class RateLimiterUnavailable(RuntimeError):
    """Raised when Redis cannot be reached; caller MUST fail closed with 503."""


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    reason: str  # "", "rate_limited", "quota_exceeded"
    minute_limit: int
    minute_remaining: int
    minute_reset_epoch: int
    daily_limit: int
    daily_remaining: int
    daily_reset_epoch: int
    retry_after_seconds: int

    def to_headers(self) -> dict[str, str]:
        headers = {
            "X-RateLimit-Limit": str(self.minute_limit),
            "X-RateLimit-Remaining": str(max(0, self.minute_remaining)),
            "X-RateLimit-Reset": str(self.minute_reset_epoch),
            "X-Quota-Limit": str(self.daily_limit),
            "X-Quota-Remaining": str(max(0, self.daily_remaining)),
            "X-Quota-Reset": str(self.daily_reset_epoch),
        }
        if not self.allowed:
            headers["Retry-After"] = str(max(1, self.retry_after_seconds))
        return headers


def check_and_consume(
    *,
    api_key_id: int,
    rate_limit_per_minute: int,
    daily_quota: int,
    now: datetime | None = None,
) -> RateLimitResult:
    """Atomically check and increment per-minute and daily UTC counters."""
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    minute_bucket = current.strftime("%Y%m%d%H%M")
    day_bucket = current.strftime("%Y%m%d")

    next_minute = current.replace(second=0, microsecond=0) + timedelta(minutes=1)
    next_day = current.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)

    minute_reset_epoch = int(next_minute.timestamp())
    daily_reset_epoch = int(next_day.timestamp())

    min_key = f"rl:min:{api_key_id}:{minute_bucket}"
    day_key = f"rl:day:{api_key_id}:{day_bucket}"

    try:
        client = get_redis_client()
        raw = client.eval(
            _ATOMIC_CHECK_AND_INCR_LUA,
            2,
            min_key,
            day_key,
            int(rate_limit_per_minute),
            int(daily_quota),
            120,     # 2 min TTL covers minute window + skew
            90_000,  # 25 hr TTL covers UTC day + skew
        )
    except RedisError as exc:
        raise RateLimiterUnavailable("Rate limit backend unavailable.") from exc

    allowed_flag = int(raw[0]) == 1
    reason_code = int(raw[1])
    min_count = int(raw[2])
    day_count = int(raw[3])

    if allowed_flag:
        return RateLimitResult(
            allowed=True,
            reason="",
            minute_limit=rate_limit_per_minute,
            minute_remaining=max(0, rate_limit_per_minute - min_count),
            minute_reset_epoch=minute_reset_epoch,
            daily_limit=daily_quota,
            daily_remaining=max(0, daily_quota - day_count),
            daily_reset_epoch=daily_reset_epoch,
            retry_after_seconds=0,
        )

    if reason_code == 1:
        retry_after = max(1, int((next_minute - current).total_seconds()) + 1)
        reason = "rate_limited"
    else:
        retry_after = max(1, int((next_day - current).total_seconds()) + 1)
        reason = "quota_exceeded"

    return RateLimitResult(
        allowed=False,
        reason=reason,
        minute_limit=rate_limit_per_minute,
        minute_remaining=max(0, rate_limit_per_minute - min_count),
        minute_reset_epoch=minute_reset_epoch,
        daily_limit=daily_quota,
        daily_remaining=max(0, daily_quota - day_count),
        daily_reset_epoch=daily_reset_epoch,
        retry_after_seconds=retry_after,
    )
