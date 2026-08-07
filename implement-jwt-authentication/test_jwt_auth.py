===
import time
import pytest
import jwt as pyjwt

from jwt_auth import (
    JWTAuth,
    TokenError,
    TokenExpiredError,
    TokenRevokedError,
    TokenInvalidError,
    ALGORITHM,
)

SECRET = "test-secret-key-32chars-long!!"


@pytest.fixture
def auth():
    return JWTAuth(secret=SECRET, access_ttl=10, refresh_ttl=60, issuer="test")


# ------------------------------------------------------------------ #
#  Issuance                                                            #
# ------------------------------------------------------------------ #

class TestIssuance:
    def test_issue_returns_both_tokens(self, auth):
        result = auth.issue_tokens("user1", ["admin"])
        assert "access_token" in result
        assert "refresh_token" in result
        assert result["token_type"] == "Bearer"
        assert result["expires_in"] == 10

    def test_access_token_payload(self, auth):
        result = auth.issue_tokens("user1", ["admin", "viewer"])
        payload = pyjwt.decode(result["access_token"], SECRET, algorithms=[ALGORITHM])
        assert payload["sub"] == "user1"
        assert payload["roles"] == ["admin", "viewer"]
        assert payload["type"] == "access"
        assert payload["iss"] == "test"
        assert "jti" in payload
        assert "exp" in payload

    def test_refresh_token_payload(self, auth):
        result = auth.issue_tokens("user1", ["admin"])
        payload = pyjwt.decode(result["refresh_token"], SECRET, algorithms=[ALGORITHM])
        assert payload["type"] == "refresh"
        assert payload["sub"] == "user1"

    def test_extra_claims_merged(self, auth):
        result = auth.issue_tokens("u1", [], extra={"org": "acme"})
        payload = pyjwt.decode(result["access_token"], SECRET, algorithms=[ALGORITHM])
        assert payload["org"] == "acme"


# ------------------------------------------------------------------ #
#  Validation                                                          #
# ------------------------------------------------------------------ #

class TestValidation:
    def test_valid_access_token(self, auth):
        tokens = auth.issue_tokens("user1", ["reader"])
        payload = auth.validate_access_token(tokens["access_token"])
        assert payload["sub"] == "user1"

    def test_expired_access_token(self):
        a = JWTAuth(secret=SECRET, access_ttl=-1)
        tokens = a.issue_tokens("user1", [])
        with pytest.raises(TokenExpiredError):
            a.validate_access_token(tokens["access_token"])

    def test_refresh_token_rejected_as_access(self, auth):
        tokens = auth.issue_tokens("user1", [])
        with pytest.raises(TokenInvalidError, match="Not an access token"):
            auth.validate_access_token(tokens["refresh_token"])

    def test_access_token_rejected_as_refresh(self, auth):
        tokens = auth.issue_tokens("user1", [])
        with pytest.raises(TokenInvalidError, match="Not a refresh token"):
            auth.validate_refresh_token(tokens["access_token"])

    def test_tampered_signature(self, auth):
        tokens = auth.issue_tokens("user1", [])
        bad_token = tokens["access_token"] + "x"
        with pytest.raises(TokenInvalidError):
            auth.validate_access_token(bad_token)

    def test_wrong_secret(self, auth):
        tokens = auth.issue_tokens("user1", [])
        other = JWTAuth(secret="different-secret-32-chars-long!!")
        with pytest.raises(TokenInvalidError):
            other.validate_access_token(tokens["access_token"])


# ------------------------------------------------------------------ #
#  Refresh rotation                                                    #
# ------------------------------------------------------------------ #

class TestRotation:
    def test_rotate_returns_new_pair(self, auth):
        tokens = auth.issue_tokens("user1", ["editor"])
        new = auth.rotate_refresh_token(tokens["refresh_token"])
        assert "access_token" in new
        assert "refresh_token" in new
        payload = pyjwt.decode(new["access_token"], SECRET, algorithms=[ALGORITHM])
        assert payload["sub"] == "user1"
        assert payload["roles"] == ["editor"]

    def test_old_refresh_revoked_after_rotation(self, auth):
        tokens = auth.issue_tokens("user1", [])
        auth.rotate_refresh_token(tokens["refresh_token"])
        with pytest.raises(TokenRevokedError):
            auth.validate_refresh_token(tokens["refresh_token"])

    def test_rotate_rejects_access_token(self, auth):
        tokens = auth.issue_tokens("user1", [])
        with pytest.raises(TokenInvalidError):
            auth.rotate_refresh_token(tokens["access_token"])


# ------------------------------------------------------------------ #
#  Revocation                                                          #
# ------------------------------------------------------------------ #

class TestRevocation:
    def test_revoke_single_token(self, auth):
        tokens = auth.issue_tokens("user1", [])
        auth.revoke_token(tokens["access_token"])
        with pytest.raises(TokenRevokedError):
            auth.validate_access_token(tokens["access_token"])

    def test_revoke_does_not_affect_other_tokens(self, auth):
        t1 = auth.issue_tokens("user1", [])
        t2 = auth.issue_tokens("user1", [])
        auth.revoke_token(t1["access_token"])
        # t2 still valid
        payload = auth.validate_access_token(t2["access_token"])
        assert payload["sub"] == "user1"

    def test_revoke_all_user_tokens(self, auth):
        tokens = auth.issue_tokens("user1", [])
        auth.revoke_all_user_tokens("user1")
        with pytest.raises(TokenRevokedError):
            auth.validate_access_token(tokens["access_token"])

    def test_revoke_all_does_not_affect_other_users(self, auth):
        t_a = auth.issue_tokens("alice", [])
        t_b = auth.issue_tokens("bob", [])
        auth.revoke_all_user_tokens("alice")
        # bob still valid
        payload = auth.validate_access_token(t_b["access_token"])
        assert payload["sub"] == "bob"


# ------------------------------------------------------------------ #
#  Middleware helper                                                    #
# ------------------------------------------------------------------ #

class TestMiddleware:
    def test_valid_bearer_header(self, auth):
        tokens = auth.issue_tokens("user1", ["admin"])
        payload = auth.auth_middleware(f"Bearer {tokens['access_token']}")
        assert payload["sub"] == "user1"

    def test_missing_header(self, auth):
        with pytest.raises(TokenInvalidError, match="Missing"):
            auth.auth_middleware("")

    def test_wrong_scheme(self, auth):
        with pytest.raises(TokenInvalidError, match="Missing"):
            auth.auth_middleware("Basic abcdef")

    def test_revoked_token_via_middleware(self, auth):
        tokens = auth.issue_tokens("user1", [])
        auth.revoke_token(tokens["access_token"])
        with pytest.raises(TokenRevokedError):
            auth.auth_middleware(f"Bearer {tokens['access_token']}")