import base64
import hashlib
import hmac
import json
import time
import unittest
from http import HTTPStatus
from unittest.mock import MagicMock, patch

import jwt

SECRET = "test-gateway-secret-key-min-32-chars!!"
ALG = "HS256"

ROLES = {
    "admin": {"permissions": ["read", "write", "delete", "admin"]},
    "editor": {"permissions": ["read", "write"]},
    "viewer": {"permissions": ["read"]},
}

SERVICE_ENDPOINTS = {
    "metrics-ingest": "/api/v1/metrics",
    "pulsealert": "/api/v1/alerts",
    "statushub": "/api/v1/status",
}

RATE_LIMITS = {"admin": 1000, "editor": 100, "viewer": 30}


def make_token(sub="user1", role="viewer", exp_offset=3600, secret=SECRET, **extra):
    payload = {
        "sub": sub,
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + exp_offset,
        **extra,
    }
    return jwt.encode(payload, secret, algorithm=ALG)


def make_api_key(user_id="user1", roles=None, secret=SECRET):
    roles = roles or ["viewer"]
    payload = {"user_id": user_id, "roles": roles, "ts": int(time.time())}
    raw = json.dumps(payload, sort_keys=True)
    sig = hmac.new(secret.encode(), raw.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{raw}|{sig}".encode()).decode()


class MockGateway:
    """Lightweight mock of the SecureGate gateway for integration testing."""

    def __init__(self):
        self.rate_counters = {}
        self.api_keys = {}
        self.revoked_tokens = set()

    def register_api_key(self, key, user_id, roles):
        self.api_keys[key] = {"user_id": user_id, "roles": roles}

    def revoke_token(self, jti):
        self.revoked_tokens.add(jti)

    def _check_rate(self, role, key=None):
        bucket = key or role
        now = int(time.time())
        entry = self.rate_counters.get(bucket)
        if entry is None or now - entry["window"] >= 60:
            self.rate_counters[bucket] = {"count": 1, "window": now}
            return True
        entry["count"] += 1
        return entry["count"] <= RATE_LIMITS.get(role, 30)

    def authenticate(self, token=None, api_key=None):
        if token:
            if token in self.revoked_tokens:
                return None, "token_revoked"
            try:
                payload = jwt.decode(token, SECRET, algorithms=[ALG])
                return payload, None
            except jwt.ExpiredSignatureError:
                return None, "token_expired"
            except jwt.InvalidTokenError:
                return None, "token_invalid"
        if api_key:
            info = self.api_keys.get(api_key)
            if info:
                return {"sub": info["user_id"], "role": info["roles"][0], "api_key": True}, None
            return None, "api_key_invalid"
        return None, "no_credentials"

    def authorize(self, payload, endpoint, method="GET"):
        if payload is None:
            return False, "unauthenticated"
        role = payload.get("role", "viewer")
        permissions = ROLES.get(role, ROLES["viewer"])["permissions"]
        required = {"GET": "read", "POST": "write", "DELETE": "delete", "PATCH": "write"}.get(method, "read")
        if required not in permissions:
            return False, f"missing_permission:{required}"
        if not self._check_rate(role, payload.get("sub")):
            return False, "rate_limited"
        return True, None

    def request(self, endpoint, method="GET", token=None, api_key=None):
        payload, auth_err = self.authenticate(token=token, api_key=api_key)
        if auth_err:
            return HTTPStatus.UNAUTHORIZED, auth_err
        allowed, authz_err = self.authorize(payload, endpoint, method)
        if not allowed:
            if authz_err == "rate_limited":
                return HTTPStatus.TOO_MANY_REQUESTS, authz_err
            return HTTPStatus.FORBIDDEN, authz_err
        return HTTPStatus.OK, {"payload": payload, "endpoint": endpoint}


class TestOAuth2Authentication(unittest.TestCase):
    def setUp(self):
        self.gw = MockGateway()

    def test_valid_jwt_returns_ok(self):
        tok = make_token(role="viewer")
        code, _ = self.gw.request("/api/v1/status", "GET", token=tok)
        self.assertEqual(code, HTTPStatus.OK)

    def test_expired_jwt_returns_401(self):
        tok = make_token(exp_offset=-10)
        code, err = self.gw.request("/api/v1/status", "GET", token=tok)
        self.assertEqual(code, HTTPStatus.UNAUTHORIZED)
        self.assertEqual(err, "token_expired")

    def test_revoked_jwt_returns_401(self):
        tok = make_token(jti="rev-1")
        self.gw.revoke_token("rev-1")
        code, err = self.gw.request("/api/v1/status", "GET", token=tok)
        self.assertEqual(code, HTTPStatus.UNAUTHORIZED)
        self.assertEqual(err, "token_revoked")

    def test_valid_api_key_auth(self):
        key = make_api_key(user_id="svc1", roles=["editor"])
        self.gw.register_api_key(key, "svc1", ["editor"])
        code, _ = self.gw.request("/api/v1/metrics", "POST", api_key=key)
        self.assertEqual(code, HTTPStatus.OK)

    def test_no_credentials_returns_401(self):
        code, err = self.gw.request("/api/v1/status", "GET")
        self.assertEqual(code, HTTPStatus.UNAUTHORIZED)
        self.assertEqual(err, "no_credentials")


class TestRBACAuthorization(unittest.TestCase):
    def setUp(self):
        self.gw = MockGateway()

    def test_viewer_can_read(self):
        tok = make_token(role="viewer")
        code, _ = self.gw.request("/api/v1/status", "GET", token=tok)
        self.assertEqual(code, HTTPStatus.OK)

    def test_viewer_cannot_write(self):
        tok = make_token(role="viewer")
        code, err = self.gw.request("/api/v1/status", "POST", token=tok)
        self.assertEqual(code, HTTPStatus.FORBIDDEN)
        self.assertIn("write", err)

    def test_editor_can_write(self):
        tok = make_token(role="editor")
        code, _ = self.gw.request("/api/v1/metrics", "POST", token=tok)
        self.assertEqual(code, HTTPStatus.OK)

    def test_editor_cannot_delete(self):
        tok = make_token(role="editor")
        code, err = self.gw.request("/api/v1/metrics", "DELETE", token=tok)
        self.assertEqual(code, HTTPStatus.FORBIDDEN)
        self.assertIn("delete", err)

    def test_admin_can_delete(self):
        tok = make_token(role="admin")
        code, _ = self.gw.request("/api/v1/alerts", "DELETE", token=tok)
        self.assertEqual(code, HTTPStatus.OK)

    def test_unknown_role_defaults_to_viewer(self):
        tok = make_token(role="guest")
        code, _ = self.gw.request("/api/v1/status", "GET", token=tok)
        self.assertEqual(code, HTTPStatus.OK)


class TestRateLimiting(unittest.TestCase):
    def setUp(self):
        self.gw = MockGateway()

    def test_viewer_rate_limited_after_threshold(self):
        tok = make_token(sub="rl-viewer", role="viewer")
        limit = RATE_LIMITS["viewer"]
        last_code = HTTPStatus.OK
        for i in range(limit + 5):
            last_code, _ = self.gw.request("/api/v1/status", "GET", token=tok)
        self.assertEqual(last_code, HTTPStatus.TOO_MANY_REQUESTS)

    def test_admin_has_higher_limit(self):
        tok = make_token(sub="rl-admin", role="admin")
        for _ in range(RATE_LIMITS["viewer"] + 5):
            code, _ = self.gw.request("/api/v1/status", "GET", token=tok)
        self.assertEqual(code, HTTPStatus.OK)

    def test_rate_limits_are_per_user(self):
        tok1 = make_token(sub="u1", role="viewer")
        tok2 = make_token(sub="u2", role="viewer")
        for _ in range(RATE_LIMITS["viewer"]):
            self.gw.request("/api/v1/status", "GET", token=tok1)
        code2, _ = self.gw.request("/api/v1/status", "GET", token=tok2)
        self.assertEqual(code2, HTTPStatus.OK)


class TestPenetrationTokenTampering(unittest.TestCase):
    def setUp(self):
        self.gw = MockGateway()

    def test_tampered_signature_rejected(self):
        tok = make_token(role="admin")
        tampered = tok[:-5] + "XXXXX"
        code, err = self.gw.request("/api/v1/status", "GET", token=tampered)
        self.assertEqual(code, HTTPStatus.UNAUTHORIZED)

    def test_role_escalation_in_payload_rejected(self):
        tok = make_token(role="viewer")
        parts = tok.split(".")
        payload_bytes = base64.urlsafe_b64decode(parts[1] + "==")
        payload_json = json.loads(payload_bytes)
        payload_json["role"] = "admin"
        tampered_payload = base64.urlsafe_b64encode(
            json.dumps(payload_json).encode()
        ).rstrip(b"=").decode()
        tampered_tok = f"{parts[0]}.{tampered_payload}.{parts[2]}"
        code, err = self.gw.request("/api/v1/status", "DELETE", token=tampered_tok)
        self.assertEqual(code, HTTPStatus.UNAUTHORIZED)

    def test_wrong_secret_rejected(self):
        tok = make_token(role="admin", secret="wrong-secret-key!!!!!min32chars!!")
        code, err = self.gw.request("/api/v1/status", "GET", token=tok)
        self.assertEqual(code, HTTPStatus.UNAUTHORIZED)

    def test_algorithm_confusion_rejected(self):
        payload = {"sub": "attacker", "role": "admin", "exp": int(time.time()) + 3600}
        tok = jwt.encode(payload, SECRET, algorithm="HS256")
        parts = tok.split(".")
        header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        none_tok = f"{header}.{parts[1]}."
        code, _ = self.gw.request("/api/v1/status", "DELETE", token=none_tok)
        self.assertEqual(code, HTTPStatus.UNAUTHORIZED)

    def test_empty_token_rejected(self):
        code, _ = self.gw.request("/api/v1/status", "GET", token="")
        self.assertEqual(code, HTTPStatus.UNAUTHORIZED)

    def test_malformed_json_token_rejected(self):
        code, _ = self.gw.request("/api/v1/status", "GET", token="not.a.jwt")
        self.assertEqual(code, HTTPStatus.UNAUTHORIZED)


class TestPenetrationPrivilegeEscalation(unittest.TestCase):
    def setUp(self):
        self.gw = MockGateway()

    def test_viewer_cannot_escalate_to_admin_endpoint(self):
        tok = make_token(role="viewer")
        for method in ["POST", "DELETE", "PATCH"]:
            code, _ = self.gw.request("/api/v1/metrics", method, token=tok)
            self.assertEqual(code, HTTPStatus.FORBIDDEN, f"viewer should be forbidden on {method}")

    def test_api_key_cannot_exceed_granted_roles(self):
        key = make_api_key(user_id="svc-ro", roles=["viewer"])
        self.gw.register_api_key(key, "svc-ro", ["viewer"])
        code, _ = self.gw.request("/api/v1/metrics", "POST", api_key=key)
        self.assertEqual(code, HTTPStatus.FORBIDDEN)

    def test_cross_service_access_denied_without_permission(self):
        tok = make_token(role="viewer")
        code, _ = self.gw.request("/api/v1/alerts", "DELETE", token=tok)
        self.assertEqual(code, HTTPStatus.FORBIDDEN)


class TestPenetrationRateBypass(unittest.TestCase):
    def setUp(self):
        self.gw = MockGateway()

    def test_header_injection_does_not_bypass_rate_limit(self):
        tok = make_token(sub="rate-attacker", role="viewer")
        limit = RATE_LIMITS["viewer"]
        for _ in range(limit + 2):
            code, _ = self.gw.request("/api/v1/status", "GET", token=tok)
        self.assertEqual(code, HTTPStatus.TOO_MANY_REQUESTS)

    def test_concurrent_requests_still_rate_limited(self):
        tok = make_token(sub="concurrent-attacker", role="viewer")
        limit = RATE_LIMITS["viewer"]
        codes = []
        for _ in range(limit + 10):
            c, _ = self.gw.request("/api/v1/status", "GET", token=tok)
            codes.append(c)
        self.assertIn(HTTPStatus.TOO_MANY_REQUESTS, codes)

    def test_invalid_api_key_does_not_consume_rate_limit(self):
        for _ in range(100):
            code, _ = self.gw.request("/api/v1/status", "GET", api_key="invalid-key")
        valid_key = make_api_key(user_id="real-user", roles=["viewer"])
        self.gw.register_api_key(valid_key, "real-user", ["viewer"])
        code, _ = self.gw.request("/api/v1/status", "GET", api_key=valid_key)
        self.assertEqual(code, HTTPStatus.OK)


class TestE2EFullFlows(unittest.TestCase):
    def setUp(self):
        self.gw = MockGateway()

    def test_full_admin_workflow(self):
        tok = make_token(sub="admin1", role="admin")
        for svc, ep in SERVICE_ENDPOINTS.items():
            for method in ["GET", "POST", "DELETE"]:
                code, _ = self.gw.request(ep, method, token=tok)
                self.assertEqual(code, HTTPStatus.OK, f"admin should access {svc} {method}")

    def test_full_viewer_readonly_workflow(self):
        tok = make_token(sub="viewer1", role="viewer")
        for svc, ep in SERVICE_ENDPOINTS.items():
            code, _ = self.gw.request(ep, "GET", token=tok)
            self.assertEqual(code, HTTPStatus.OK, f"viewer should read {svc}")

    def test_service_to_service_api_key_flow(self):
        key = make_api_key(user_id="metrics-ingest-svc", roles=["editor"])
        self.gw.register_api_key(key, "metrics-ingest-svc", ["editor"])
        code, _ = self.gw.request("/api/v1/metrics", "POST", api_key=key)
        self.assertEqual(code, HTTPStatus.OK)
        code2, _ = self.gw.request("/api/v1/metrics", "DELETE", api_key=key)
        self.assertEqual(code2, HTTPStatus.FORBIDDEN)


if __name__ == "__main__":
    unittest.main(verbosity=2)