import time
import json
import hashlib
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, Callable, Dict, Any, List


class Tier(Enum):
    FREE = "free"
    STANDARD = "standard"
    PREMIUM = "premium"
    INTERNAL = "internal"


@dataclass
class TierConfig:
    limit: int
    window_seconds: int


TIER_CONFIGS: Dict[Tier, TierConfig] = {
    Tier.FREE: TierConfig(limit=60, window_seconds=60),
    Tier.STANDARD: TierConfig(limit=300, window_seconds=60),
    Tier.PREMIUM: TierConfig(limit=1000, window_seconds=60),
    Tier.INTERNAL: TierConfig(limit=5000, window_seconds=60),
}

DEFAULT_TIER = Tier.FREE
PENALTY_MULTIPLIER = 2.0
ABUSE_THRESHOLD = 3


class StorageBackend:
    def get(self, key: str) -> Optional[str]:
        raise NotImplementedError

    def set(self, key: str, value: str, ex: Optional[int] = None) -> None:
        raise NotImplementedError

    def delete(self, key: str) -> None:
        raise NotImplementedError


class InMemoryBackend(StorageBackend):
    def __init__(self):
        self._store: Dict[str, tuple] = {}

    def get(self, key: str) -> Optional[str]:
        entry = self._store.get(key)
        if entry is None:
            return None
        value, expires_at = entry
        if expires_at is not None and time.time() > expires_at:
            del self._store[key]
            return None
        return value

    def set(self, key: str, value: str, ex: Optional[int] = None) -> None:
        expires_at = None if ex is None else time.time() + ex
        self._store[key] = (value, expires_at)

    def delete(self, key: str) -> None:
        self._store.pop(key, None)


class RedisBackend(StorageBackend):
    def __init__(self, redis_client):
        self._redis = redis_client

    def get(self, key: str) -> Optional[str]:
        val = self._redis.get(key)
        return val.decode("utf-8") if val else None

    def set(self, key: str, value: str, ex: Optional[int] = None) -> None:
        self._redis.set(key, value, ex=ex)

    def delete(self, key: str) -> None:
        self._redis.delete(key)


@dataclass
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    reset_at: float
    retry_after: Optional[int] = None
    reason: Optional[str] = None


class SlidingWindowRateLimiter:
    def __init__(
        self,
        backend: StorageBackend,
        tier_configs: Optional[Dict[Tier, TierConfig]] = None,
        key_prefix: str = "rl",
        on_abuse: Optional[Callable[[str, Dict[str, Any]], None]] = None,
    ):
        self._backend = backend
        self._tiers = tier_configs or TIER_CONFIGS
        self._prefix = key_prefix
        self._on_abuse = on_abuse

    def _storage_key(self, identity: str, tier: Tier) -> str:
        return f"{self._prefix}:{tier.value}:{hashlib.sha256(identity.encode()).hexdigest()[:16]}"

    def _sliding_window_key(self, identity: str, tier: Tier) -> str:
        return f"{self._prefix}:sw:{tier.value}:{hashlib.sha256(identity.encode()).hexdigest()[:16]}"

    def check(
        self,
        identity: str,
        tier: Tier = DEFAULT_TIER,
        override_limit: Optional[int] = None,
        override_window: Optional[int] = None,
    ) -> RateLimitResult:
        cfg = self._tiers[tier]
        limit = override_limit or cfg.limit
        window = override_window or cfg.window_seconds
        now = time.time()
        window_start = now - window

        sw_key = self._sliding_window_key(identity, tier)
        penalty_key = f"{self._prefix}:penalty:{tier.value}:{hashlib.sha256(identity.encode()).hexdigest()[:16]}"

        effective_limit = limit
        penalty_data = self._backend.get(penalty_key)
        if penalty_data:
            p = json.loads(penalty_data)
            effective_limit = max(1, int(limit / p.get("multiplier", 1.0)))

        raw = self._backend.get(sw_key)
        if raw:
            data = json.loads(raw)
            timestamps = [ts for ts in data.get("t", []) if ts > window_start]
        else:
            timestamps = []

        count = len(timestamps)
        remaining = max(0, effective_limit - count - 1)
        reset_at = now + window if count > 0 else now + window

        if count >= effective_limit:
            oldest = min(timestamps) if timestamps else now
            retry_after = max(1, int(oldest + window - now))
            return RateLimitResult(
                allowed=False,
                limit=effective_limit,
                remaining=0,
                reset_at=reset_at,
                retry_after=retry_after,
                reason="rate_limit_exceeded",
            )

        return RateLimitResult(
            allowed=True,
            limit=effective_limit,
            remaining=remaining,
            reset_at=reset_at,
        )

    def record(
        self,
        identity: str,
        tier: Tier = DEFAULT_TIER,
        override_limit: Optional[int] = None,
        override_window: Optional[int] = None,
    ) -> RateLimitResult:
        cfg = self._tiers[tier]
        limit = override_limit or cfg.limit
        window = override_window or cfg.window_seconds
        now = time.time()
        window_start = now - window

        sw_key = self._sliding_window_key(identity, tier)
        penalty_key = f"{self._prefix}:penalty:{tier.value}:{hashlib.sha256(identity.encode()).hexdigest()[:16]}"

        effective_limit = limit
        penalty_data = self._backend.get(penalty_key)
        if penalty_data:
            p = json.loads(penalty_data)
            effective_limit = max(1, int(limit / p.get("multiplier", 1.0)))

        result = self.check(identity, tier, override_limit, override_window)
        if not result.allowed:
            violations = 1
            if penalty_data:
                p = json.loads(penalty_data)
                violations = p.get("violations", 0) + 1
            self._backend.set(
                penalty_key,
                json.dumps({"multiplier": PENALTY_MULTIPLIER, "violations": violations}),
                ex=window * 4,
            )
            if violations >= ABUSE_THRESHOLD and self._on_abuse:
                self._on_abuse(identity, {
                    "tier": tier.value,
                    "violations": violations,
                    "effective_limit": effective_limit,
                    "window": window,
                })
            return result

        raw = self._backend.get(sw_key)
        if raw:
            data = json.loads(raw)
            timestamps = [ts for ts in data.get("t", []) if ts > window_start]
        else:
            timestamps = []
        timestamps.append(now)

        self._backend.set(sw_key, json.dumps({"t": timestamps}), ex=window + 1)
        return result

    def clear(self, identity: str, tier: Tier = DEFAULT_TIER) -> None:
        sw_key = self._sliding_window_key(identity, tier)
        penalty_key = f"{self._prefix}:penalty:{tier.value}:{hashlib.sha256(identity.encode()).hexdigest()[:16]}"
        self._backend.delete(sw_key)
        self._backend.delete(penalty_key)

    def gateway_middleware_hook(self, request_headers: Dict[str, str]) -> RateLimitResult:
        identity = request_headers.get("X-Client-Id") or request_headers.get("X-Forwarded-For", "anonymous")
        tier_name = request_headers.get("X-Rate-Tier", DEFAULT_TIER.value)
        try:
            tier = Tier(tier_name)
        except ValueError:
            tier = DEFAULT_TIER
        return self.record(identity, tier)