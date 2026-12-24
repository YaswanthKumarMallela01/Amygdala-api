# Amygdala Threat Model (STRIDE)

**Scope:** Multi-tenant Auth-as-a-Service API (`src/`), hosted ceremonies (`/verify-bot`, `/passkey`), Python SDK (`sdk/python/`), OAuth 2.1 + CIMD Authorization Server (`/oauth/*`), and protected MCP resource servers (`examples/mcp-server/`).

## Trust Boundaries

1. **End User Browser ↔ Amygdala Hosted Pages** (`/verify-bot`, `/passkey`, `/oauth/authorize`, `/reset-password`)
2. **Customer Backend ↔ Amygdala API** (`x-api-key` scoped to a single `api_clients.id`)
3. **AI Agent (MCP Client) ↔ Amygdala OAuth 2.1 AS** (CIMD HTTPS URLs, PKCE codes, bearer tokens)
4. **AI Agent ↔ MCP Resource Server** (`Authorization: Bearer <at+jwt>`, RFC 9728 metadata, RFC 7662 introspection)
5. **Amygdala API ↔ Data Stores** (PostgreSQL, Redis, Resend/Brevo/Gmail HTTPS relays, Cloudflare Turnstile)

## STRIDE Analysis & Mitigations

| Category | Threat | Mitigation in Amygdala | Residual Risk / Follow-Up |
| --- | --- | --- | --- |
| **Spoofing** | Cross-tenant JWT replay (token for Project A used on Project B or Console) | Every JWT carries `aud` (project ID or `amygdala-console`), distinct header `typ` (`at+jwt`, `mfa+jwt`, `otp+jwt`), and unique `jti`. `authMiddleware` checks `typ`, `aud`, **and** `user.client_id === expectedClientId` (`403 TENANT_MISMATCH`). | Older pre-Phase 5 tokens without `aud`/`typ` are rejected; users re-authenticate once. |
| **Spoofing** | MFA/OTP challenge token substituted as access token | Distinct `typ` headers (`mfa+jwt`, `otp+jwt`) rejected by `authMiddleware` and Python SDK JWKS verifier. | None for RS256 verifiers checking `typ`. |
| **Spoofing** | Mix-up attack across OAuth authorization servers | RFC 9207 `iss` parameter is returned on every `/oauth/authorize` redirect (including errors); clients strictly compare `iss`. | Clients must actually enforce `iss` check. |
| **Spoofing** | Passkey registered on Project A used on Project B | `webauthn_credentials` and `webauthn_challenges` are strictly scoped by `client_id`. Hosted `/passkey` validates caller `origin`/`redirect_uri` against `allowed_origins`. | Shared hosted `rpId` means browser displays Amygdala's domain during ceremony. |
| **Tampering** | TOTP secret theft or tampering in database | AES-256-GCM encryption at rest (`mfa-crypto.service.ts`) with authenticated tag verification (`enc:v1:<iv>:<tag>:<ct>`). | Set dedicated `MFA_ENCRYPTION_KEY` in Render so `JWT_PRIVATE_KEY` rotation doesn't re-derive the fallback key. |
| **Tampering** | Replaying TOTP codes or `mfaToken` challenges | Atomic `mfa_last_verified_step` guard blocks same/earlier 30s time-step replay; `consumed_challenge_jtis` makes `mfaToken` single-use (`401 MFA_TOKEN_ALREADY_USED`). | Distributed clock skew tolerance is kept minimal via `otplib` default window. |
| **Tampering** | Parallel brute-force TOCTOU against 6-digit OTPs | Atomic SQL `UPDATE ... SET attempts = attempts + 1 WHERE ... AND used = false AND expires_at > now() AND attempts < $max` caps attempts under row lock, plus `crypto.timingSafeEqual` and atomic `SET used = true ... AND used = false RETURNING`. | Email delivery channel security depends on the user's mailbox. |
| **Tampering** | Audit log modification or deletion | `security_audit_logs` has a PostgreSQL `BEFORE UPDATE OR DELETE` trigger raising an exception. | A DB superuser with `DISABLE TRIGGER` could bypass it; ship logs off-box for external WORM retention in high-compliance deployments. |
| **Repudiation** | Disputed MFA changes, blocks, or AI agent grants | Append-only `security_audit_logs` records `request_id`, `event_type`, `actor_user_id`, `target_user_id`, `client_id`, `ip_address`, `user_agent`, `outcome`, and redacted `metadata`. | Expand audit calls to every remaining password-reset/key route as needed. |
| **Information Disclosure** | Secrets/PII leaked in logs or URLs | `pino-http` redacts `authorization`, `x-api-key`, `cookie`, and URL query tokens; `sanitizeAuditMetadata()` recursively redacts secret/token/OTP/password keys; `no-store` headers on `/v1/auth` & `/console/auth`; OAuth 2.1 §5 rejects tokens in query strings. | Always keep `.env` secrets out of source control and client bundles. |
| **Information Disclosure** | SSRF via CIMD `client_id` URL fetch | `cimd.service.ts` enforces HTTPS only, non-root path, no credentials, no IP literals, DNS resolution check blocking loopback/RFC 1918/CGNAT/link-local/ULA/multicast (IPv4 & IPv6), HTTP redirects rejected (`3xx`), 64 KiB streaming byte cap, and 5 s timeout. | DNS rebinding between `dns.lookup()` and TCP connect is theoretically possible on very short TTLs; pinning the resolved IP in a custom `lookup` callback would close that final gap. |
| **Denial of Service** | Credential stuffing / distributed MFA brute force | Global & auth-route Redis rate limits, Cloudflare Turnstile on signup/login, AND per-account MFA lockout (`mfa_attempts:<userId>`, max 5 / 15 min → `429 MFA_LOCKED`). | Free-tier Render cold starts add first-request latency. |
| **Elevation of Privilege** | Over-scoped AI agent or stale access after revocation | OAuth 2.1 tokens bind `aud = resource` (RFC 8707) and least-privilege `scope` (`mcp:tools:list`, `mcp:tools:call`, `mcp:resources:read`). Revoking a grant cascades to all access/refresh tokens immediately; MCP resource servers check live RFC 7662 introspection. | Introspection adds one HTTP call per tool invocation (good security/revocation guarantee; short-lived cache optional for very high RPS). |
| **Elevation of Privilege** | Runtime schema drift / accidental DDL injection | Zero `CREATE TABLE` / `ALTER TABLE` statements remain in runtime request paths (enforced by automated test `06_no_runtime_ddl.test.ts`). | Migrations must run before serving traffic after deploys. |
| **Elevation of Privilege** | Replacing/disabling MFA with a stolen long-lived session | `POST /mfa/enroll` keeps new secrets in `mfa_pending_secret` until verified; replacing or disabling MFA requires recent re-auth (`403 REAUTH_REQUIRED`: password, current TOTP, recovery code, or `iat` ≤ 10 min). | Recovery codes are shown once; users must store them securely. |

## Out-of-Scope Items

- Enterprise SAML SSO, billing/metering, SMS OTP, and dashboard visual redesigns.
- Dynamic Client Registration (RFC 7591), deprecated in MCP authorization spec revision `2026-07-28`.
