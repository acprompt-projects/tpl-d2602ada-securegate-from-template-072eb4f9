===
import time
import hashlib
import hmac
from collections import defaultdict
from typing import Optional

import jwt

ALGORITHM = "HS256"
DEFAULT_ACCESS_TTL = 900       # 15 minutes
DEFAULT_REFRESH_TTL = 604800   # 7 days


class TokenError(Exception):
    """Base exception for token operations."""


class TokenExpiredError(TokenError):
    """Token has expired."""


class TokenRevokedError(TokenError):
    """Token has been revoked."""


class TokenInvalidError(TokenError):
    """Token is malformed or signature fails."""


class _RevocationStore:
    """In-memory revocation store.  Tracks revoked JTI values and their expiry
    so the set can be pruned lazily and never grows without bound."""

    def __init__(self):
        self._revoked: dict[str, float] = {}   # jti -> expires_at

    def revoke(self, jti: str, expires_at: float) -> None:
        self._revoked[jti] = expires_at

    def is_revoked(self, jti: str) -> bool:
        exp = self._revoked.get(jti)
        if exp is None:
            return False
        if time.time() > exp:
            del self._revoked[jti]
            return False
        return True

    def revoke_all_for_user(self, user_id: str, issued_before: float) -> None:
        self._user_cutoffs[user_id] = issued_before

    def is_user_revoked(self, user_id: str, iat: float) -> bool:
        cutoff = self._user_cutoffs.get(user_id)
        if cutoff is None:
            return False
        return iat < cutoff


class JWTAuth:
    """Core JWT authentication middleware.

    Parameters
    ----------
    secret : str
        HMAC secret used for signing and verification.
    access_ttl : int
        Lifetime of access tokens in seconds.
    refresh_ttl : int
        Lifetime of refresh tokens in seconds.
    issuer : str
        Value placed in the ``iss`` claim.
    """

    def __init__(
        self,
        secret: str,
        access_ttl: int = DEFAULT_ACCESS_TTL,
        refresh_ttl: int = DEFAULT_REFRESH_TTL,
        issuer: str = "securegate",
    ):
        self._secret = secret
        self.access_ttl = access_ttl
        self.refresh_ttl = refresh_ttl
        self.issuer = issuer
        self._revocation = _RevocationStore()

    # ------------------------------------------------------------------ #
    #  Token issuance                                                      #
    # ------------------------------------------------------------------ #

    def issue_tokens(self, user_id: str, roles: list[str], extra: Optional[dict] = None) -> dict:
        """Return a dict with ``access_token`` and ``refresh_token``."""
        now = int(time.time())
        common = {"sub": user_id, "roles": roles, "iss": self.issuer}
        if extra:
            common.update(extra)

        access_jti = self._make_jti(user_id, now, "access")
        access_payload = {
            **common,
            "jti": access_jti,
            "iat": now,
            "exp": now + self.access_ttl,
            "type": "access",
        }
        access_token = jwt.encode(access_payload, self._secret, algorithm=ALGORITHM)

        refresh_jti = self._make_jti(user_id, now, "refresh")
        refresh_payload = {
            **common,
            "jti": refresh_jti,
            "iat": now,
            "exp": now + self.refresh_ttl,
            "type": "refresh",
        }
        refresh_token = jwt.encode(refresh_payload, self._secret, algorithm=ALGORITHM)

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_in": self.access_ttl,
            "token_type": "Bearer",
        }

    # ------------------------------------------------------------------ #
    #  Token validation                                                    #
    # ------------------------------------------------------------------ #

    def validate_access_token(self, token: str) -> dict:
        """Decode and validate an *access* token.  Returns payload dict."""
        payload = self._decode(token)
        if payload.get("type") != "access":
            raise TokenInvalidError("Not an access token")
        if self._revocation.is_revoked(payload["jti"]):
            raise TokenRevokedError("Token has been revoked")
        if self._revocation.is_user_revoked(payload["sub"], payload["iat"]):
            raise TokenRevokedError("All user tokens revoked before this token")
        return payload

    def validate_refresh_token(self, token: str) -> dict:
        """Decode and validate a *refresh* token."""
        payload = self._decode(token)
        if payload.get("type") != "refresh":
            raise TokenInvalidError("Not a refresh token")
        if self._revocation.is_revoked(payload["jti"]):
            raise TokenRevokedError("Refresh token has been revoked")
        if self._revocation.is_user_revoked(payload["sub"], payload["iat"]):
            raise TokenRevokedError("All user tokens revoked before this token")
        return payload

    # ------------------------------------------------------------------ #
    #  Refresh-token rotation                                              #
    # ------------------------------------------------------------------ #

    def rotate_refresh_token(self, refresh_token: str) -> dict:
        """Validate the refresh token, revoke it, and issue a new pair."""
        payload = self.validate_refresh_token(refresh_token)
        # Revoke old refresh token
        self._revocation.revoke(payload["jti"], payload["exp"])
        # Issue new pair (carry forward sub, roles)
        return self.issue_tokens(
            user_id=payload["sub"],
            roles=payload.get("roles", []),
        )

    # ------------------------------------------------------------------ #
    #  Revocation                                                          #
    # ------------------------------------------------------------------ #

    def revoke_token(self, token: str) -> None:
        """Revoke a single token (access or refresh) by its JTI."""
        payload = self._decode(token)
        self._revocation.revoke(payload["jti"], payload["exp"])

    def revoke_all_user_tokens(self, user_id: str) -> None:
        """Revoke every token for *user_id* issued before now."""
        self._revocation.revoke_all_for_user(user_id, time.time())

    # ------------------------------------------------------------------ #
    #  Middleware helper                                                    #
    # ------------------------------------------------------------------ #

    def auth_middleware(self, auth_header: str) -> dict:
        """Parse an ``Authorization: Bearer <token>`` header and return the
        validated access-token payload, or raise ``TokenError``."""
        if not auth_header or not auth_header.startswith("Bearer "):
            raise TokenInvalidError("Missing or malformed Authorization header")
        token = auth_header[len("Bearer "):]
        return self.validate_access_token(token)

    # ------------------------------------------------------------------ #
    #  Internals                                                           #
    # ------------------------------------------------------------------ #

    def _decode(self, token: str) -> dict:
        try:
            return jwt.decode(token, self._secret, algorithms=[ALGORITHM])
        except jwt.ExpiredSignatureError as exc:
            raise TokenExpiredError("Token has expired") from exc
        except jwt.InvalidTokenError as exc:
            raise TokenInvalidError(f"Invalid token: {exc}") from exc

    @staticmethod
    def _make_jti(user_id: str, iat: int, token_type: str) -> str:
        raw = f"{user_id}:{iat}:{token_type}"
        return hashlib.sha256(raw.encode()).hexdigest()[:32]