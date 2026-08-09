import time
import unittest
from unittest.mock import MagicMock
from rate_limiter import (
    SlidingWindowRateLimiter,
    InMemoryBackend,
    Tier,
    TierConfig,
    TIER_CONFIGS,
    RateLimitResult,
)


class TestInMemoryBackend(unittest.TestCase):
    def test_get_set(self):
        b = InMemoryBackend()
        b.set("k", "v")
        self.assertEqual(b.get("k"), "v")

    def test_expiration(self):
        b = InMemoryBackend()
        b.set("k", "v", ex=1)
        self.assertEqual(b.get("k"), "v")
        time.sleep(1.1)
        self.assertIsNone(b.get("k"))

    def test_delete(self):
        b = InMemoryBackend()
        b.set("k", "v")
        b.delete("k")
        self.assertIsNone(b.get("k"))


class TestSlidingWindowRateLimiter(unittest.TestCase):
    def _make_limiter(self, limit=5, window=60, on_abuse=None):
        cfg = {Tier.FREE: TierConfig(limit=limit, window_seconds=window)}
        return SlidingWindowRateLimiter(
            InMemoryBackend(), tier_configs=cfg, on_abuse=on_abuse
        )

    def test_first_request_allowed(self):
        limiter = self._make_limiter(limit=5, window=60)
        result = limiter.record("user1")
        self.assertTrue(result.allowed)
        self.assertEqual(result.remaining, 4)

    def test_limit_exceeded(self):
        limiter = self._make_limiter(limit=3, window=60)
        for _ in range(3):
            r = limiter.record("user1")
            self.assertTrue(r.allowed)
        r = limiter.record("user1")
        self.assertFalse(r.allowed)
        self.assertEqual(r.remaining, 0)
        self.assertEqual(r.reason, "rate_limit_exceeded")
        self.assertIsNotNone(r.retry_after)

    def test_independent_identities(self):
        limiter = self._make_limiter(limit=2, window=60)
        limiter.record("userA")
        limiter.record("userA")
        r = limiter.record("userB")
        self.assertTrue(r.allowed)

    def test_window_slide(self):
        limiter = self._make_limiter(limit=2, window=1)
        limiter.record("user1")
        limiter.record("user1")
        r = limiter.record("user1")
        self.assertFalse(r.allowed)
        time.sleep(1.1)
        r = limiter.record("user1")
        self.assertTrue(r.allowed)

    def test_check_does_not_record(self):
        limiter = self._make_limiter(limit=2, window=60)
        r = limiter.check("user1")
        self.assertTrue(r.allowed)
        r2 = limiter.check("user1")
        self.assertTrue(r2.allowed)

    def test_penalty_on_repeated_violations(self):
        limiter = self._make_limiter(limit=3, window=60)
        for _ in range(3):
            limiter.record("user1")
        for _ in range(5):
            limiter.record("user1")
        r = limiter.check("user1")
        self.assertFalse(r.allowed)
        self.assertLess(r.limit, 3)

    def test_abuse_callback(self):
        abuse_events = []
        def on_abuse(identity, info):
            abuse_events.append((identity, info))
        limiter = self._make_limiter(limit=1, window=60, on_abuse=on_abuse)
        limiter.record("user1")
        for i in range(3):
            limiter.record("user1")
        self.assertTrue(len(abuse_events) >= 1)
        self.assertEqual(abuse_events[0][0], "user1")

    def test_clear(self):
        limiter = self._make_limiter(limit=1, window=60)
        limiter.record("user1")
        r = limiter.record("user1")
        self.assertFalse(r.allowed)
        limiter.clear("user1")
        r = limiter.record("user1")
        self.assertTrue(r.allowed)

    def test_override_limit_and_window(self):
        limiter = self._make_limiter(limit=5, window=60)
        r = limiter.record("user1", override_limit=10, override_window=120)
        self.assertTrue(r.allowed)
        self.assertEqual(r.limit, 10)

    def test_gateway_middleware_hook(self):
        limiter = self._make_limiter(limit=5, window=60)
        headers = {"X-Client-Id": "svc-metrics", "X-Rate-Tier": "free"}
        r = limiter.gateway_middleware_hook(headers)
        self.assertTrue(r.allowed)
        r2 = limiter.gateway_middleware_hook(headers)
        self.assertTrue(r2.allowed)

    def test_gateway_hook_ip_fallback(self):
        limiter = self._make_limiter(limit=5, window=60)
        headers = {"X-Forwarded-For": "10.0.0.1"}
        r = limiter.gateway_middleware_hook(headers)
        self.assertTrue(r.allowed)

    def test_tier_isolation(self):
        cfg = {
            Tier.FREE: TierConfig(limit=2, window_seconds=60),
            Tier.PREMIUM: TierConfig(limit=100, window_seconds=60),
        }
        limiter = SlidingWindowRateLimiter(InMemoryBackend(), tier_configs=cfg)
        for _ in range(2):
            limiter.record("user1", Tier.FREE)
        r = limiter.record("user1", Tier.FREE)
        self.assertFalse(r.allowed)
        r2 = limiter.record("user1", Tier.PREMIUM)
        self.assertTrue(r2.allowed)


if __name__ == "__main__":
    unittest.main()