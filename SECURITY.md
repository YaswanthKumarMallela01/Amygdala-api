# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Amygdala**, please do **not** open a public GitHub issue with exploit details.

- **Email:** `amygdala.auth@gmail.com`
- **Subject:** `[SECURITY] Brief summary`
- Please include steps to reproduce, affected endpoints/files, and potential impact. We aim to acknowledge reports within **48 hours** and issue a fix or mitigation plan promptly.

## Supported Versions

| Version | Supported |
| --- | --- |
| `master` (latest deployed) | Yes |
| Older commits / tags | No |

## Core Security Controls

- **Tenant isolation:** Every RS256 JWT carries `aud` (project ID, `amygdala-console`, or MCP resource URI), distinct header `typ` (`at+jwt`, `mfa+jwt`, `otp+jwt`), and unique `jti`. Middleware verifies `typ`, `aud`, and `users.client_id`.
- **Exact-origin redirect & CORS validation:** No substring or suffix matching (`localhost`/`onrender.com`). Wildcard `*` is forbidden for redirects and never combined with `Access-Control-Allow-Credentials: true`. `/console/auth` enforces strict origin and `Referer` checks.
- **Database security:** Verified TLS (`rejectUnauthorized: true`) is enabled by default for PostgreSQL connections (`DATABASE_SSL_CA` supported; `DATABASE_SSL_MODE=disable` strictly for local/disposable test instances). All multi-step state mutations use real single-connection transactions (`withTransaction`). Zero runtime DDL (`CREATE`/`ALTER TABLE`) runs inside request paths.
- **Atomic auth primitives:** Refresh token rotation uses `SELECT ... FOR UPDATE` inside a DB transaction with family-wide reuse detection; OAuth `state` uses atomic Redis `GETDEL`; OTP attempt counting and consumption execute atomically in SQL; WebAuthn challenges and handoff codes are consumed atomically once.
- **MFA & OAuth linking:** TOTP secrets are encrypted at rest with AES-256-GCM (`MFA_ENCRYPTION_KEY`), pending secrets are isolated in `mfa_pending_secret` until verified, replacing/disabling MFA requires recent re-authentication (`403 REAUTH_REQUIRED`), recovery codes are SHA-256 hashed and single-use, TOTP step replay and `mfaToken` replay are blocked, and per-account Redis lockouts stop distributed brute force. OAuth sign-in enforces MFA when enrolled/allowed and refuses auto-linking unverified provider emails to existing accounts.
- **AI Agent / MCP `2026-07-28` authorization:** Mandatory PKCE `S256`, RFC 8707 `resource` binding, RFC 9207 `iss` responses, browser sign-in + CSRF-protected consent (`_csrf` cookie + hidden input verified with `timingSafeEqual`), SSRF-hardened Client ID Metadata Document fetching (HTTPS only, DNS IP blocklist, no redirects, 64 KiB cap, 5 s timeout), and instant cascading grant revocation.
- **Auditability:** Append-only `security_audit_logs` protected by a PostgreSQL `BEFORE UPDATE OR DELETE` trigger, recursive metadata redaction, `X-Request-Id` correlation, and `pino-http` header/URL redaction.
- **Key hygiene:** Never commit `.env`, `private.pem`, API keys, `SMTP_PASS`, `TURNSTILE_SECRET_KEY`, or `MFA_ENCRYPTION_KEY`. If a key is ever exposed, rotate immediately (using `JWT_PREVIOUS_PUBLIC_KEYS` for zero-downtime JWT key rotation overlap).

## Further Reading

- STRIDE Threat Model: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- Hosted Cross-Domain Passkeys: [`docs/PASSKEYS_HOSTED_FLOW.md`](docs/PASSKEYS_HOSTED_FLOW.md)
- MCP `2026-07-28` Design Doc: [`docs/MCP_AUTH_DESIGN_2026-07-28.md`](docs/MCP_AUTH_DESIGN_2026-07-28.md)
- Load Test Results: [`docs/LOAD_TEST_RESULTS.md`](docs/LOAD_TEST_RESULTS.md)
