# SecureGate Auth Architecture & Security Model

## 1. Overview

SecureGate is a centralized authentication/authorization gateway that sits in front of platform microservices (metrics-ingest, pulsealert, statushub, config-store, audit-log). All inbound traffic passes through SecureGate for identity verification, permission checks, and rate enforcement.

```
Client → [API Key / Credentials] → SecureGate → [JWT + RBAC check] → Microservice
```

## 2. JWT Authentication Flow

### 2.1 Token Acquisition

**OAuth2 Client Credentials Grant** (service-to-service):
```
POST /auth/token
  Authorization: Basic base64(client_id:client_secret)
  Body: grant_type=client_credentials&scope=metrics.write alerts.read
→ 200 { access_token, token_type="Bearer", expires_in, scope }
```

**OAuth2 Authorization Code Grant** (user-facing apps):
```
GET  /auth/authorize?response_type=code&client_id=...&redirect_uri=...&scope=...&state=...
→ 302 redirect_uri?code=AUTH_CODE&state=...

POST /auth/token
  Body: grant_type=authorization_code&code=AUTH_CODE&redirect_uri=...&client_id=...&client_secret=...
→ 200 { access_token, refresh_token, token_type="Bearer", expires_in, scope }
```

**API Key Exchange** (programmatic access):
```
POST /auth/token
  Headers: X-API-Key=<api_key>
  Body: grant_type=api_key
→ 200 { access_token, token_type="Bearer", expires_in, scope }
```

### 2.2 JWT Structure

```json
{
  "header": { "alg": "RS256", "typ": "JWT", "kid": "sg-key-2024-01" },
  "payload": {
    "iss": "securegate",
    "sub": "<subject-id>",
    "aud": ["metrics-ingest","pulsealert"],
    "exp": 1700000000,
    "iat": 1699999200,
    "jti": "<unique-token-id>",
    "scope": "metrics.write alerts.read",
    "roles": ["operator"],
    "org_id": "<tenant-org-id>",
    "azp": "<client_id>"
  }
}
```

- **Signing**: RS256 (asymmetric; gateway signs with private key, services verify with public key)
- **Key Rotation**: JWKS endpoint at `/.well-known/jwks.json`; keys rotated every 90 days, overlap period 48h

## 3. Token Lifecycle

| Event | Detail |
|---|---|
| **Issuance** | Access token TTL: 15 min. Refresh token TTL: 7 days. API-key-exchanged token TTL: 1 hour. |
| **Refresh** | `POST /auth/token grant_type=refresh_token`. New access token + rotated refresh token issued; old refresh token revoked (refresh token rotation). |
| **Validation** | On every request: verify signature (JWKS), check `exp`/`nbf`, validate `iss`==`securegate`, confirm `aud` includes target service, check `jti` not in revocation list. |
| **Revocation** | `DELETE /auth/tokens/{jti}` adds JIT to revocation cache (Redis, TTL = remaining token lifetime). Supports bulk revocation by `sub` or `org_id`. |
| **Introspection** | `POST /auth/introspect` — RFC 7662 compliant. Returns `{ active, sub, scope, roles, exp }`. Services use this for opaque validation if local JWT verification is insufficient. |

## 4. RBAC Permission Model

### 4.1 Role Definitions

| Role | Scope | Description |
|---|---|---|
| `admin` | All services, all actions | Full platform administration. Manage users, roles, API keys, system config. |
| `operator` | Read all, write metrics & alerts | Day-to-day ops: ingest metrics, manage alert rules, acknowledge incidents, view dashboards. |
| `viewer` | Read only | View dashboards, status pages, metric data, alert history. No write operations. |
| `service` | Inter-service only | Machine identity for service-to-service calls. Scoped to specific service audiences. |
| `api-consumer` | External API access | Third-party integrations via API keys. Permissions bounded by API key scope. |

### 4.2 Permission Matrix

Permissions follow the pattern `resource.action`:

| Permission | admin | operator | viewer | service | api-consumer |
|---|---|---|---|---|---|
| `metrics.write` | ✓ | ✓ | — | ✓ (aud) | ✓ (key scope) |
| `metrics.read` | ✓ | ✓ | ✓ | ✓ (aud) | ✓ (key scope) |
| `alerts.write` | ✓ | ✓ | — | ✓ (aud) | — |
| `alerts.read` | ✓ | ✓ | ✓ | ✓ (aud) | ✓ (key scope) |
| `alerts.acknowledge` | ✓ | ✓ | — | — | — |
| `incidents.manage` | ✓ | ✓ | — | — | — |
| `incidents.read` | ✓ | ✓ | ✓ | — | ✓ (key scope) |
| `status.write` | ✓ | — | — | — | — |
| `status.read` | ✓ | ✓ | ✓ | — | ✓ (key scope) |
| `users.manage` | ✓ | — | — | — | — |
| `users.read` | ✓ | — | — | — | — |
| `apikeys.manage` | ✓ | — | — | — | — |
| `config.write` | ✓ | — | — | ✓ (aud) | — |
| `config.read` | ✓ | ✓ | — | ✓ (aud) | — |

### 4.3 Enforcement

- **Gateway-level**: SecureGate extracts `roles` and `scope` from JWT, matches against required permission for the route. Rejects with `403 Forbidden` if insufficient.
- **Service-level (defense in depth)**: Downstream services re-verify JWT and apply fine-grained checks (e.g., row-level tenant isolation via `org_id`).
- **Scope takes precedence**: If JWT `scope` field is narrower than role permissions, scope wins (principle of least privilege).

## 5. API Key Management

| Operation | Endpoint | Auth Required |
|---|---|---|
| Create key | `POST /api-keys` — body: `{ name, scopes[], expires_at, ttl }` | `admin` |
| List keys | `GET /api-keys` | `admin` |
| Rotate key | `POST /api-keys/{id}/rotate` — returns new key value, old key remains valid for 24h grace period | `admin` |
| Revoke key | `DELETE /api-keys/{id}` — immediate revocation | `admin` |
| Audit key usage | `GET /api-keys/{id}/usage` | `admin` |

- Keys are prefixed `sg_live_` / `sg_test_` for environment identification.
- Raw key values shown only once at creation; stored as SHA-256 hash.
- Rate limits attached per key; default: 100 req/min.

## 6. Rate Limiting Strategy

### 6.1 Tiers

| Dimension | Key | Default Limit | Window |
|---|---|---|---|
| Per API key | `rl:apikey:{key_id}` | 100 req/min (configurable per key) | Sliding |
| Per user (JWT sub) | `rl:user:{sub}` | 200 req/min | Sliding |
| Per IP | `rl:ip:{ip}` | 300 req/min | Sliding |
| Global per service | `rl:svc:{service_name}` | 10,000 req/min | Fixed |
| Per org/tenant | `rl:org:{org_id}` | 5,000 req/min | Sliding |

### 6.2 Algorithm

- **Sliding window counter** via Redis: sorted-set of timestamps per key, prune entries outside window, count remaining. O(log N) per request.
- **Headers returned**: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`.
- **On limit exceeded**: Return `429 Too Many Requests` with `Retry-After` header and body `{ error: "rate_limit_exceeded", retry_after: <seconds> }`.

### 6.3 Burst Allowance

Short bursts accommodated via token-bucket overlay: each limiter allows 2× rate for up to 5 seconds, then enforces steady-state rate.

## 7. API Contracts (Gateway Routes)

### Auth Endpoints

```
POST   /auth/token              — Issue JWT (all grant types)
POST   /auth/introspect         — RFC 7662 token introspection
DELETE /auth/tokens/{jti}       — Revoke specific token
DELETE /auth/tokens?sub={sub}   — Revoke all tokens for subject
GET    /.well-known/jwks.json   — Public key set for JWT verification
GET    /auth/authorize          — Authorization code flow start
```

### API Key Endpoints

```
POST   /api-keys                — Create API key
GET    /api-keys                — List keys (paginated)
GET    /api-keys/{id}           — Get key metadata
POST   /api-keys/{id}/rotate    — Rotate key
DELETE /api-keys/{id}           — Revoke key
GET    /api-keys/{id}/usage     — Usage audit log
```

### Proxy Pass-Through

```
ANY    /v1/{service}/**         — Authenticated proxy to downstream service
```

All proxied requests inject headers: `X-User-Id`, `X-Org-Id`, `X-Roles`, `X-Scopes`, `X-Request-Id`.

### Standard Error Envelope

```json
{
  "error": "forbidden",
  "error_description": "Insufficient permissions: requires alerts.write, token has alerts.read",
  "request_id": "req_abc123",
  "timestamp": "2024-01-15T10:30:00Z"
}
```

HTTP codes: `401` (unauthenticated), `403` (unauthorized/insufficient scope), `429` (rate limited), `503` (downstream unavailable).

## 8. Threat Model

### 8.1 Threats & Mitigations

| Threat | Impact | Likelihood | Mitigation |
|---|---|---|---|
| **Stolen API key** | Attacker impersonates key owner, accesses scoped data | Medium | Keys SHA-256 hashed at rest; rotation with grace period; per-key rate limits limit blast radius; audit log on every key use; immediate revocation. |
| **Compromised JWT signing key** | Attacker mints arbitrary tokens | Low (ops burden) | RS256 with HSM-backed private key; 90-day rotation with 48h JWKS overlap; key ID (`kid`) in header enables seamless rotation. |
| **Token replay** | Reused token after intended session end | Medium | Short TTL (15 min); `jti` uniqueness enforced; revocation cache for explicit logout; token bound to `org_id` for tenant isolation. |
| **Refresh token theft** | Long-lived credential stolen to mint new access tokens | Medium | Refresh token rotation (one-time use); old refresh token added to revocation cache; detection: if rotated token reused, revoke entire token family for `sub`. |
| **Excessive scope escalation** | Token grants more permissions than needed | Low | `scope` field is intersection of requested scope, client allowed scope, and role permissions — narrowest wins. Authorization endpoint validates scope against client registration. |
| **DDoS / rate limit bypass** | Service overwhelmed | Medium | Layered rate limits (IP → key → user → org → global); token-bucket burst with hard ceiling; 429 responses are lightweight; upstream circuit breakers. |
| **Cross-tenant data access** | Tenant A accesses Tenant B data | Low | `org_id` in JWT enforced at gateway; downstream services must filter queries by `org_id` (defense in depth); integration tests verify tenant isolation. |
| **Man-in-the-middle** | Tokens intercepted in transit | Low | TLS 1.3 enforced; HSTS with long max-age; no token in URL params; `Secure`+`HttpOnly`+`SameSite=Strict` cookies for browser flows. |
| **Downstream service spoofing** | Rogue service accepts unvalidated tokens | Low | Services must verify JWT against JWKS (not trust gateway headers alone); mTLS between gateway and services; service mesh mutual auth recommended. |

### 8.2 Security Invariants

1. No token is valid without a verifiable RSA signature from a current or overlapping JWKS key.
2. Every authenticated request has a traceable `jti` or API key ID logged in the audit trail.
3. A revoked token is rejected within ≤1 second (Redis revocation cache, synchronous write).
4. Scope is always the intersection of (requested, client-allowed, role-permitted) — never superset.
5. No cross-tenant access is possible without `admin` role AND explicit `org_id` override (audited).
6. Rate limits are enforced before any downstream request is made.
