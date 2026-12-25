<div align="center">

<img src="fevicon.png" alt="Amygdala" width="76" height="76" />

# Amygdala

**Production-grade, Open-Source Multi-Tenant Authentication-as-a-Service API**

*Ship production auth, zero-config bot defense, cross-domain passkeys, and AI agent OAuth 2.1 (MCP `2026-07-28`) in one API key — with zero vendor lock-in and one-prompt integration.*

[![CI](https://github.com/YaswanthKumarMallela01/Amygdala-api/actions/workflows/ci.yml/badge.svg)](https://github.com/YaswanthKumarMallela01/Amygdala-api/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-v1.1.0-1f6b5c.svg)](package.json)
[![Node.js](https://img.shields.io/badge/Node.js-18+-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.x-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Express](https://img.shields.io/badge/Express-4.x-000000?logo=express)](https://expressjs.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Supabase-4169E1?logo=postgresql&logoColor=white)](https://supabase.com/)
[![Redis](https://img.shields.io/badge/Redis-Upstash-DC382D?logo=redis&logoColor=white)](https://upstash.com/)
[![Python SDK](https://img.shields.io/badge/SDK-amygdala--auth-3776AB?logo=python&logoColor=white)](sdk/python/README.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-0f1e1b.svg)](package.json)

[**Live API**](https://amygdala-api-37nt.onrender.com) · [**Readiness**](https://amygdala-api-37nt.onrender.com/ready) · [**OAuth Discovery**](https://amygdala-api-37nt.onrender.com/.well-known/oauth-authorization-server) · [**JWKS**](https://amygdala-api-37nt.onrender.com/.well-known/jwks.json) · [**AI Agent Prompt**](AGENT_INTEGRATION_PROMPT.md) · [**Security Policy**](SECURITY.md) · [**Python SDK**](sdk/python/README.md) · [**GitHub**](https://github.com/YaswanthKumarMallela01/Amygdala-api)

</div>

---

## Table of Contents

- [Why Amygdala?](#why-amygdala)
- [Key Features](#key-features)
- [Architecture](#architecture)
- [Tech Stack](#tech-stack)
- [Quick Start (Local Development)](#quick-start-local-development)
- [Environment Variables](#environment-variables)
- [API Reference](#api-reference)
- [Standardized Auth Responses & Error Codes](#standardized-auth-responses--error-codes)
- [Zero-Config Cloudflare Turnstile (Any Domain)](#zero-config-cloudflare-turnstile-any-domain)
- [Cross-Domain Passkeys (WebAuthn)](#cross-domain-passkeys-webauthn)
- [AI Agent Auth (OAuth 2.1 & MCP 2026-07-28)](#ai-agent-auth-oauth-21--mcp-2026-07-28)
- [Custom User Profile Columns & OAuth Follow-Up](#custom-user-profile-columns--oauth-follow-up)
- [Email Delivery & Light-Theme Templates](#email-delivery--light-theme-templates)
- [Developer Console & Platform Admin](#developer-console--platform-admin)
- [Security Architecture](#security-architecture)
- [Operations, Load Test & Proof](#operations-load-test--proof)
- [Deployment (Render / Docker)](#deployment-render--docker)
- [Project Structure](#project-structure)
- [License](#license)

---

## Why Amygdala?

Most auth setups force a bad tradeoff: spend weeks rebuilding cryptography, OAuth PKCE, bot protection, key rotation, and session revocation from scratch — **or** lock your user directory behind closed-source auth SaaS where every new domain needs manual CAPTCHA/DNS setup and AI agent authorization is bolted on later.

**Amygdala gives you hardened, multi-tenant authentication that stays 100% yours — and integrates in minutes:**

1. Create a **project / API key** in the Developer Dashboard (default **3 free keys** per developer; unlimited for configured owner emails) and list your app's exact origin(s), e.g. `https://myapp.pages.dev`.
2. Copy the **project-specific AI Agent Integration Prompt** right inside **Projects** (tailored to your exact custom columns and policies) — or use the static **Default Template** in **Documentation** — and paste it into Cursor, Claude Code, GitHub Copilot, or Antigravity.
3. Pass `x-api-key` on every `/v1/auth/*` request and verify tenant-bound **RS256 JWTs** locally against `/.well-known/jwks.json` — zero extra per-domain Cloudflare or DNS setup.

### How Amygdala Compares

| Capability | Amygdala (MIT, Open Source) | Traditional Hosted Auth SaaS | Rolling Auth From Scratch |
|---|---|---|---|
| **Data Ownership & Lock-In** | Self-hostable on your Postgres + Redis; archived `past_users` retained in your DB | User data and auth policies live behind vendor APIs | You own it, and you maintain every migration |
| **Setup With AI Coding Agents** | Built-in **1-click tailored prompt** per project (policies, error codes, custom columns) | Manual SDK docs, webhooks, and glue code | Unstructured boilerplate re-written per app |
| **Bot Defense Across Client Domains** | **Zero-config hosted Turnstile** (`/verify-bot` + `/amygdala-turnstile.js`) | Usually requires configuring keys/domains per app | Manual widget & proxy `remoteip` debugging |
| **Cross-Domain WebAuthn Passkeys** | **Hosted `/passkey` + 60 s single-use handoff** — zero customer DNS setup | Often tied to custom domains or higher plans | Complex `rpId` & challenge state engineering |
| **AI Agent Auth (MCP `2026-07-28`)** | **Built-in OAuth 2.1 AS** (PKCE `S256`, RFC 8707/9207, SSRF-guarded CIMD, consent UI) | Often missing or separate product | Months of RFC work & SSRF hardening |
| **Custom Profile Columns + OAuth Gap** | Schema editor, `PATCH /me` merge, OAuth gap flags & **Excel `.xlsx` export** | Metadata blobs + custom follow-up logic | Hand-built migrations, forms & exports |
| **Free-Tier Hosting Compatibility** | HTTPS (port 443) email relays (Google Apps Script / Brevo / Resend) work on Render Free | External SMTP/domain DNS verification often required | Outbound SMTP blocked on free cloud tiers |
| **Security Verification** | CI-verified on real **Postgres 16 + Redis 7 + Playwright Chromium** + `pytest` | Opaque black-box implementation | Usually minimal auth/concurrency tests |

> [!TIP]
> **One backend for every app you ship:** spin up isolated tenants with distinct `sessionTtlMinutes`, OTP/MFA policies, custom columns, and Excel exports — all managed from a single Amygdala console.

---

## Key Features

| Category | Capabilities |
|---|---|
| **Multi-Tenant Isolation** | Each API key acts as an isolated tenant with its own user directory, sessions, policies, and archived users. The same email can register independently in different projects. |
| **Credentials & Tokens** | Argon2id password hashing, 15-minute RS256 tenant-bound access JWTs (`aud`, `typ: at+jwt`, `jti`, `sid`), derived RFC 7638 JWKS `kid` with overlap key rotation (`JWT_PREVIOUS_PUBLIC_KEYS`), rotating opaque refresh tokens, and family-wide reuse/theft detection. |
| **OAuth 2.1 (PKCE)** | Multi-tenant Google (Authorization Code + PKCE `S256` with strict `id_token` `iss`/`aud`/`exp`/`sub`/`email` validation) and GitHub sign-in with dynamic exact-origin `redirect_uri`, MFA enforcement on OAuth login, verified-email account linking, atomic Redis `GETDEL` state consumption, and automatic user name extraction. |
| **Email OTP (Signup, Login & Standalone)** | CSPRNG 6-digit OTPs (SHA-256 hashed, `timingSafeEqual`, **atomic SQL attempt counting & single-use consumption**, max 5 attempts, 30s cooldown) for first-time signup (`requireSignupOtp`), repeat login (`requireLoginOtp`), and custom project actions (`POST /v1/auth/otp/{request,verify,resend}`). |
| **Hardened TOTP MFA & Recovery Codes** | RFC 6238 TOTP encrypted at rest (**AES-256-GCM**), pending secret kept in `mfa_pending_secret` until verified, recent re-auth required to replace/disable (`403 REAUTH_REQUIRED`), 10 SHA-256-hashed single-use recovery codes, step replay blocking (`mfa_last_verified_step`), single-use `mfaToken` JTIs, and per-account Redis lockout (`429 MFA_LOCKED`). |
| **Cross-Domain Passkeys (WebAuthn)** | `@simplewebauthn/server` v14 passkeys scoped strictly per project (`client_id`) with expiring single-use challenges and hosted `/passkey` popup/redirect + single-use 60s handoff code exchange so any customer domain can use passkeys with zero DNS setup. |
| **AI Agent Auth (MCP `2026-07-28`)** | Full OAuth 2.1 Authorization Server (`/oauth/*`), RFC 8414 metadata discovery, mandatory PKCE `S256`, RFC 8707 `resource` audience binding, RFC 9207 `iss` responses, **browser sign-in + CSRF-protected consent** (Playwright Chromium E2E-verified), **Client ID Metadata Documents (CIMD)** with strict SSRF guards, RFC 7009/7662 revocation & introspection, user grant management, and an example protected MCP server. |
| **Operations, TLS & Audit Log** | `/ready` probe (Postgres + Redis), verified DB TLS by default with bundled **Supabase Root 2021 CA**, `SIGTERM`/`SIGINT` graceful shutdown, `X-Request-Id` correlation & expanded OAuth/token URL redaction in `pino-http`, migration-only schema (`001`–`019`, zero runtime DDL), and Postgres-enforced **append-only `security_audit_logs`**. |
| **Zero-Config Turnstile** | Hosted `/verify-bot` popup/redirect + drop-in `/amygdala-turnstile.js` helper runs on Amygdala's Cloudflare-verified domain, so any integrated website gets real bot defense with zero per-domain Cloudflare configuration. |
| **Custom User Profile Columns** | Per-project custom schema (`text`, `number`, `phone`, `email`, `date`, `select`, required flags) with quick presets, lossless `PATCH /v1/auth/me` merging, Google/GitHub OAuth profile-completion flags, dashboard columns, and Excel export columns. |
| **Live Session Policy & Revocation** | Configurable absolute session TTL (`1 minute` to `365 days`), automatic superseding of older logins on the same device, live `sid`-bound revocation, and distinct `SESSION_REVOKED` messages (manual revoke vs. replaced login vs. TTL expiry). |
| **Blocking & Soft-Delete Archiving** | Tenant or global user blocking (`403 USER_BLOCKED_BY_AMYGDALA` across signup, login, refresh, MFA, OAuth, and `/me`). Deleted accounts are archived into `past_users`, retaining email and `custom_data`. |
| **Excel (`.xlsx`) Export** | Multi-sheet workbook exports (`Overview`, `Users`, `Login Sessions`, `Past Users`, `Blocked Emails`) powered by `exceljs`, including custom project columns. |
| **HTTPS Email Relays** | Light-theme branded HTML emails with priority fallback: Google Apps Script HTTPS Web App (port 443) → Brevo HTTPS API (port 443) → Gmail SMTP (`465`/`587`) → Resend HTTPS API. Works seamlessly on hosts like Render Free tier that block outbound SMTP. |
| **Developer Console & Platform Admin** | Clean Light-default / Dark-toggle dashboard with instant account-switch state isolation, live background activity pill, compact single-viewport auth page, owner-only Platform Admin console, static Documentation prompt, and project-scoped integration prompt inside **Projects**. |
| **Python SDK** | Official `amygdala-auth` Python package included under [`sdk/python/`](sdk/python/README.md). |

---

## Architecture

```text
┌──────────────────────────────────────────────────────────────────────┐
│                         Integrated Client Apps                       │
│     Web SPAs · Next.js / Pages Functions · Mobile · Python APIs      │
└──────────────┬──────────────────────────────────┬────────────────────┘
               │ x-api-key + JSON                 │ Popup / Redirect
               ▼                                  ▼
┌──────────────────────────────────────────────────────────────────────┐
│                     Amygdala API Gateway (Express)                   │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │ Helmet CSP/HSTS · Redis Rate Limiter · No-Store Auth Headers   │  │
│  │ API Key & CORS Guard · Turnstile Siteverify · Zod Validation   │  │
│  └────────────────────────────────────────────────────────────────┘  │
│                                                                      │
│   /v1/auth/*      /oauth/*        /console/auth/*    /verify-bot & /passkey │
│   (Project Key)   (MCP / Agent)   (Same-Origin UI)   (Hosted Ceremonies)    │
└───────┬──────────────────┬──────────────────┬──────────────┬────────────────┘
        │                  │                  │              │
        ▼                  ▼                  ▼              ▼
  PostgreSQL (TLS)      Redis           HTTPS Email      Cloudflare
  (Supabase Root CA)  (Upstash)         Relays (443)     Turnstile
  • api_clients       • rate limits     • Gmail WebApp   • siteverify
  • users / passkeys  • login/MFA lock  • Brevo API
  • past_users        • revoked sid     • Gmail SMTP
  • refresh_tokens    • GETDEL state    • Resend API
  • tenant_login_sessions
  • oauth_grants / blocked_emails
  • security_audit_logs (append-only)
  • login_otp_codes / pending_signups / project_otp_challenges
```

### Multi-Tenant Data Isolation

- **Per-API-Key Partitioning:** `users.client_id` references `api_clients.id` (`NULL` only for Amygdala console/owner accounts).
- **Unique Email Scope:** `UNIQUE(COALESCE(client_id, nil_uuid), email)` allows the same email across different apps without collision.
- **Strict Authorization:** Every `/projects/:id/*` route verifies `api_clients.user_id = req.user.sub`. Every `/admin/*` route enforces server-side `requirePlatformOwner`.
- **No Cross-Project Replay:** Challenge JWTs (`mfa_pending`, `project_otp`) bind to `clientId` and reject cross-project verification with `403`.

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Runtime & Language** | Node.js 18+ · TypeScript 5.x |
| **Framework** | Express 4.x · Helmet · Pino (structured redacted logs) |
| **Database** | PostgreSQL (Supabase) with verified TLS (`Supabase Root 2021 CA`), `withTransaction()`, and `schema_migrations`-tracked SQL migrations (`001`–`019`) |
| **Cache & Rate Limit** | Redis (Upstash) via `ioredis` & `rate-limit-redis` |
| **Cryptography & Auth** | Argon2id · RS256 2048-bit RSA JWT (`jsonwebtoken`) · AES-256-GCM (TOTP) · `otplib` · `qrcode` · `@simplewebauthn/server` v14 |
| **Bot Defense** | Cloudflare Turnstile (hosted zero-config `/verify-bot`) |
| **Email Transport** | Google Apps Script HTTPS Relay · Brevo API · Nodemailer (Gmail SMTP) · Resend |
| **Exports & Validation** | `exceljs` (`.xlsx` workbooks) · `zod` request/env validation |
| **Testing & CI** | GitHub Actions · Disposable Postgres 16 + Redis 7 · Playwright Chromium · `pytest` |
| **Client SDK** | Official Python SDK (`sdk/python`, `amygdala-auth`) |

---

## Quick Start (Local Development)

### 1 · Clone & Install

```bash
git clone https://github.com/YaswanthKumarMallela01/Amygdala-api.git
cd Amygdala-api
npm install
```

### 2 · Generate an RS256 Keypair

```bash
openssl genpkey -algorithm RSA -out private.pem -pkeyopt rsa_keygen_bits:2048
openssl rsa -pubout -in private.pem -out public.pem
```

### 3 · Configure `.env`

```bash
cp .env.example .env
# Fill in all required values (convert PEM newlines to literal \n inside .env)
```

### 4 · Run Database Migrations

```bash
npm run migrate
```

### 5 · Create Your First API Client

```bash
npm run create-client -- --name "My App" --origins "http://localhost:3000,https://myapp.com"
```

> [!WARNING]
> **Save your API key immediately.** Amygdala displays the raw key once and stores only a one-way SHA-256 hash.

### 6 · Run the Server

```bash
# Development (hot reload)
npm run dev

# Production
npm run build && npm start
```

Local URLs:
- **Developer Dashboard:** `http://localhost:3000` (also `/test`, `/dashboard`)
- **Client Demo App:** `http://localhost:3000/client`
- **Public Policy Config:** `http://localhost:3000/config`
- **Health & Readiness:** `http://localhost:3000/health` · `http://localhost:3000/ready`
- **Discovery & JWKS:** `http://localhost:3000/.well-known/oauth-authorization-server` · `http://localhost:3000/.well-known/jwks.json`

> [!NOTE]
> For production apps, list **exact origins** in `allowed_origins` (e.g. `https://myapp.pages.dev`). Wildcard `*` is rejected for popups and redirects to prevent open-redirect and token-exfiltration attacks.

---

## Environment Variables

See [`.env.example`](.env.example) for the complete template. Never commit real secrets.

| Variable | Required | Purpose |
|---|---|---|
| `DATABASE_URL` | Yes | PostgreSQL connection string (Supabase) |
| `DATABASE_SSL_MODE` | No | `verify-full` (default: verified TLS), `disable` (local/disposable tests only), or `require-no-verify` (explicit opt-out) |
| `DATABASE_SSL_CA` | No | Optional CA certificate PEM (`\n`-escaped) for verified PostgreSQL TLS. For `.supabase.com` / `.supabase.co` hosts, Amygdala automatically verifies strictly against the bundled official **Supabase Root 2021 CA** (`src/db/certs/supabase-prod-ca-2021.crt`) |
| `REDIS_URL` | Yes | Redis connection string (Upstash) |
| `APP_BASE_URL` | Yes | Public base URL of your Amygdala instance |
| `PORT` | No | Server port (default: `3000`) |
| `JWT_PRIVATE_KEY` | Yes | RS256 private key PEM (`\n`-escaped newlines supported) |
| `JWT_PUBLIC_KEY` | Yes | RS256 public key PEM (`\n`-escaped newlines supported) |
| `JWT_PREVIOUS_PUBLIC_KEYS` | No | Previous public PEM(s) published alongside the new key in JWKS during rotation overlap (`\|\|\|`-separated or JSON array) |
| `MFA_ENCRYPTION_KEY` | Recommended | Dedicated 32-byte key (64 hex chars or base64) for AES-256-GCM encryption of TOTP secrets at rest (falls back to HKDF from `JWT_PRIVATE_KEY` with warning) |
| `GOOGLE_CLIENT_ID` | Yes | Google OAuth 2.0 client ID |
| `GOOGLE_CLIENT_SECRET` | Yes | Google OAuth 2.0 client secret |
| `GOOGLE_REDIRECT_URI` | Yes | Google OAuth callback URL |
| `GITHUB_CLIENT_ID` | Yes | GitHub OAuth App client ID |
| `GITHUB_CLIENT_SECRET` | Yes | GitHub OAuth App client secret |
| `GITHUB_REDIRECT_URI` | Yes | GitHub OAuth callback URL |
| `TURNSTILE_SITE_KEY` | Yes | Cloudflare Turnstile site key |
| `TURNSTILE_SECRET_KEY` | Yes | Cloudflare Turnstile secret key |
| `RESEND_API_KEY` | Yes | Resend API key (fallback HTTPS email transport) |
| `GMAIL_WEBAPP_URL` | No | **Recommended on Render Free:** Google Apps Script HTTPS relay `/exec` URL |
| `GMAIL_WEBAPP_SECRET` | No | Shared secret checked by the Google Apps Script Web App |
| `BREVO_API_KEY` | No | Alternative HTTPS (port 443) email transport supporting single-sender Gmail |
| `SMTP_USER` | No | Gmail address for direct SMTP (`smtp.gmail.com:465/587`) |
| `SMTP_PASS` | No | Gmail App Password (16 characters) |
| `EMAIL_FROM` | No | Sender address override for custom verified domains |
| `MASTER_API_KEY` | No | Optional server-side key for `/console/auth` (never sent to browsers) |
| `UNLIMITED_API_KEY_EMAILS` | No | Comma-separated emails exempt from the 3-free-API-key limit |
| `CLOUDFLARE_API_TOKEN` | No | Optional auto-sync of `allowed_origins` to Cloudflare Turnstile |
| `CLOUDFLARE_ACCOUNT_ID` | No | Optional Cloudflare Account ID for domain sync |

---

## API Reference

> **Base URL:** `https://amygdala-api-37nt.onrender.com`
>
> All `/v1/auth/*` endpoints require `x-api-key: <YOUR_API_KEY>` except public JWKS and OAuth callbacks. Sensitive auth routes set `Cache-Control: no-store`.

### Public & Configuration

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | None | Liveness probe (`{ "status": "ok" }`) |
| `GET` | `/ready` | None | Readiness probe verifying PostgreSQL (`SELECT 1`) and Redis (`PING`) with 2s timeout (`200` / `503`) |
| `GET` | `/config` | Optional `x-api-key` / `?api_key=` | Returns `turnstileSiteKey`, `hostedTurnstileUrl`, `hostedTurnstileScript`, `projectName?`, `emailOtpEnabled`, `signupOtpEnabled`, `loginOtpEnabled`, `mfaEnabled`, `turnstileRequiredOnSignup`, `turnstileRequiredOnLogin`, and `customFields` |
| `GET` | `/.well-known/jwks.json` | None | Root public RSA JWKS (also available at `/v1/auth/.well-known/jwks.json`) with RFC 7638 derived `kid` and overlap keys |
| `GET` | `/.well-known/oauth-authorization-server` | None | RFC 8414 metadata advertising `S256`, RFC 9207 `iss`, CIMD support, revocation & introspection endpoints |
| `GET` | `/amygdala-turnstile.js` | None | Drop-in browser helper for hosted zero-config Turnstile |
| `GET` | `/verify-bot` | `?api_key=` + `origin` or `redirect_uri` | Hosted Cloudflare Turnstile verification page |
| `GET` | `/amygdala-passkey.js` | None | Drop-in browser helper for hosted cross-domain WebAuthn passkeys |
| `GET` | `/passkey` | `?api_key=` + `origin` or `redirect_uri` | Hosted WebAuthn ceremony page running on Amygdala's `rpId` |
| `GET` | `/reset-password` | None | Hosted light-friendly password reset page |

### Passkeys (WebAuthn)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/auth/passkey/register/options` | API Key + Bearer | Create project-scoped expiring single-use registration challenge |
| `POST` | `/v1/auth/passkey/register/verify` | API Key + Bearer | Verify attestation and store credential scoped to `client_id` |
| `POST` | `/v1/auth/passkey/login/options` | API Key | Create project-scoped expiring single-use assertion challenge |
| `POST` | `/v1/auth/passkey/login/verify` | API Key | Verify assertion; returns session tokens or single-use `handoffCode` |
| `POST` | `/v1/auth/passkey/exchange` | API Key | Exchange 60s single-use `handoffCode` for tenant-bound `{ accessToken, refreshToken, expiresAt, user }` |
| `GET` / `DELETE` | `/v1/auth/passkey` / `/:id` | API Key + Bearer | List or delete current user's passkeys for this project |

### OAuth 2.1 for AI Agents (MCP Rev `2026-07-28`)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` / `POST` | `/oauth/authorize` | Console Bearer on approve | Consent screen & PKCE `S256` + RFC 8707 `resource` authorization code grant; always returns RFC 9207 `iss` |
| `POST` | `/oauth/token` | Public (PKCE `S256`) | Exchange `authorization_code` or rotate `refresh_token` → RS256 `at+jwt` bound to `aud = resource` |
| `POST` | `/oauth/revoke` | Token | RFC 7009 revocation cascading to the parent agent grant and all issued tokens |
| `POST` | `/oauth/introspect` | Token | RFC 7662 live revocation & `aud` verification for MCP resource servers |
| `GET` | `/v1/auth/agents/grants` | Bearer | List all AI agent grants authorized by the current user |
| `DELETE` | `/v1/auth/agents/grants/:grantId` | Bearer | Revoke an agent grant immediately and write `oauth.grant_revoked` to audit log |

### Credentials, Signup/Login OTP & Sessions

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/auth/signup` | API Key | Register account (Turnstile required; supports `customData`; returns session or `otpRequired` challenge when `requireSignupOtp` is enabled) |
| `POST` | `/v1/auth/signup/verify-otp` | API Key | Verify 6-digit signup OTP (`{ signupOtpToken, code }`), persist `customData`, activate account & return session |
| `POST` | `/v1/auth/signup/resend-otp` | API Key | Resend signup OTP (30s cooldown) |
| `POST` | `/v1/auth/login` | API Key | Sign in (Turnstile required; returns session, `otpRequired`, or `mfaRequired`) |
| `POST` | `/v1/auth/login/verify-otp` | API Key | Verify 6-digit login OTP (`{ otpToken, code }`) → returns session or `mfaRequired` |
| `POST` | `/v1/auth/login/resend-otp` | API Key | Resend login OTP (30s cooldown) |
| `POST` | `/v1/auth/refresh` | API Key | Rotate refresh token → `{ accessToken, refreshToken, expiresAt, user }` (reuse revokes entire family) |
| `POST` | `/v1/auth/logout` | API Key | Revoke refresh token and mark session `manual_revoked` |

### Standalone On-Demand Project OTP

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/auth/otp/request` | API Key | Email a 6-digit OTP on behalf of the project (`{ email, purpose?, ttlMinutes? }`). Returns `{ otpRequired, otpToken, projectName, purpose, maskedEmail, expiresAt, expiresInSeconds, message }` |
| `POST` | `/v1/auth/otp/verify` | API Key | Verify 6-digit code strictly scoped to calling project (`{ otpToken, code }`) → `{ verified: true, projectName, email, purpose, message }` |
| `POST` | `/v1/auth/otp/resend` | API Key | Resend project OTP (30s cooldown) |

### Profile, Custom Columns & Password Reset

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/v1/auth/me` | API Key + Bearer | Fast single-query profile (`id`, `email`, `name`, `email_verified`, `mfa_enabled`, `created_at`, `customData`, `missingRequiredFields`, `profileComplete`) + live block/revocation check |
| `PATCH` | `/v1/auth/me` | API Key + Bearer | Update `name` and/or merge `customData` without wiping previously stored columns |
| `DELETE` | `/v1/auth/me` | API Key + Bearer | Revoke sessions and archive email, metadata, and `customData` into `past_users` |
| `POST` | `/v1/auth/forgot-password` | API Key | Send 30-minute password reset link & token (generic response prevents enumeration) |
| `POST` | `/v1/auth/reset-password` | API Key | Complete password reset (`{ token, newPassword }`) |

### TOTP Multi-Factor Authentication

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/auth/mfa/enroll` | API Key + Bearer | Generate TOTP base32 secret and QR data URI |
| `POST` | `/v1/auth/mfa/verify` | API Key + (`Bearer` or body `mfaToken`) | Confirm enrollment (with `accessToken`) or complete MFA login (with `mfaToken`, 10-min TTL, issuer `amygdala`). Never returns generic `"Invalid token"` for a wrong 6-digit code |
| `DELETE` | `/v1/auth/mfa/enroll` | API Key + Bearer | Disable TOTP MFA for the authenticated user |

### Multi-Tenant OAuth 2.1

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/v1/auth/oauth/google` | `?api_key=&redirect_uri=` | Start Google OAuth 2.1 (PKCE S256) |
| `GET` | `/v1/auth/oauth/github` | `?api_key=&redirect_uri=` | Start GitHub OAuth 2.0 |
| `GET` | `/v1/auth/oauth/{google,github}/callback` | — | Exchanges code, scopes user to project, redirects to `<redirect_uri>#access_token=...&refresh_token=...` (appends `&profile_incomplete=true&missing_fields=...` only when required custom columns are missing) |

### Project & API Key Management

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` / `POST` | `/v1/auth/keys` | Bearer | List or create API keys (3 free keys default; unlimited for owner emails) |
| `DELETE` | `/v1/auth/keys/:id` | Bearer | Revoke and delete an API key |
| `GET` / `POST` | `/v1/auth/projects` | Bearer | List projects or create a new project with optional `customFields` |
| `GET` | `/v1/auth/projects/:id/stats` | Bearer | Stats + `projectName`, `sessionTtlMinutes`, `requireLoginOtp`, `requireSignupOtp`, `requireMfa`, `customFields` |
| `PATCH` | `/v1/auth/projects/:id/settings` | Bearer | Update `sessionTtlMinutes` (1–525600), `revokeExistingSessions`, `requireLoginOtp`, `requireSignupOtp`, `requireMfa`, and `customFields` |
| `GET` | `/v1/auth/projects/:id/users` | Bearer | Active/registered users (includes `oauth_providers`, `is_blocked`, `mfa_enabled`, `custom_data`) |
| `GET` | `/v1/auth/projects/:id/past-users` | Bearer | Soft-deleted archived users (retained email + `custom_data`) |
| `GET` | `/v1/auth/projects/:id/sessions` | Bearer | Login sessions (`active`, `expired`, `revoked`, IP, device, `expires_at`) |
| `DELETE` | `/v1/auth/projects/:id/sessions/:sessionId` | Bearer | Immediately revoke session & active `sid`-bound access tokens |
| `POST` | `/v1/auth/projects/:id/users/:userId/block` | Bearer | Block user (`reason?`, `scope?`) and revoke all sessions |
| `POST` | `/v1/auth/projects/:id/users/:userId/unblock` | Bearer | Restore blocked user access |
| `POST` | `/v1/auth/projects/:id/users/:userId/disable-mfa` | Bearer | Reset/disable TOTP MFA for a specific project user |
| `GET` | `/v1/auth/projects/:id/export.xlsx` | Bearer | Multi-sheet Excel export (includes dynamic custom columns) |

### Platform Admin (Owner-Only)

All `/console/auth/admin/*` endpoints enforce `requirePlatformOwner` server-side:
- `GET /admin/overview`, `GET /admin/users`, `GET /admin/sessions`, `GET /admin/past-users`, `GET /admin/export.xlsx`
- `DELETE /admin/sessions/:sessionId`, `DELETE /admin/users/:targetUserId` (archive to `past_users`)
- `POST /admin/users/:targetUserId/{block,unblock,disable-mfa}`

---

## Standardized Auth Responses & Error Codes

Every auth endpoint (`/signup`, `/login`, `/signup/verify-otp`, `/login/verify-otp`, `/mfa/verify`) returns **one of three predictable shapes**:

```jsonc
// 1. Email OTP Challenge
{
  "otpRequired": true,
  "otpToken": "<RS256 JWT>", // or "signupOtpToken" on /signup
  "projectName": "My App",
  "maskedEmail": "al***@example.com",
  "expiresAt": "2026-12-24T06:50:00.000Z",
  "expiresInSeconds": 300,
  "message": "A 6-digit verification code for My App has been sent to al***@example.com."
}

// 2. TOTP MFA Challenge (only when project requireMfa is enabled)
{
  "mfaRequired": true,
  "mfaToken": "<RS256 JWT>",
  "expiresAt": "2026-12-24T06:55:00.000Z"
}

// 3. Authenticated Session (also returned by POST /v1/auth/refresh)
{
  "accessToken": "<RS256 JWT>",
  "refreshToken": "<opaque rotating token>",
  "expiresAt": "2026-12-26T06:45:00.000Z",
  "user": { "id": "...", "email": "alice@example.com", "name": "Alice" }
}
```

### Stable Error Codes

| HTTP | `code` | Meaning |
|---|---|---|
| `400` | `INVALID_MFA_CODE` | Wrong 6-digit authenticator (TOTP) code |
| `400` | `CUSTOM_FIELDS_REQUIRED` | Missing required custom profile column(s) (`missingFields` returned) |
| `400` | `INVALID_CUSTOM_FIELD` | Custom column value failed type or `select` option validation |
| `401` | `SESSION_REVOKED` | Session invalidated — distinct `error` messages for manual revoke, newer device login replacement, and TTL expiry |
| `400` | `PASSKEY_CHALLENGE_INVALID` | WebAuthn challenge expired or already consumed |
| `401` | `PASSKEY_CODE_INVALID` | Hosted passkey handoff code invalid, expired, or already used |
| `401` | `MFA_TOKEN_EXPIRED` | MFA challenge JWT expired (10-min TTL) |
| `401` | `MFA_TOKEN_INVALID` | Missing, tampered, wrong-issuer, or cross-project MFA challenge token |
| `401` | `MFA_TOKEN_ALREADY_USED` | Single-use `mfaToken` `jti` was already consumed |
| `403` | `TENANT_MISMATCH` | Token `aud` / user `client_id` does not belong to calling project |
| `403` | `REAUTH_REQUIRED` | Replacing or disabling MFA requires recent re-authentication |
| `403` | `USER_BLOCKED_BY_AMYGDALA` | Account/email blocked by Amygdala (includes optional `reason`) |
| `403` | `TURNSTILE_REQUIRED` | Missing `turnstileToken` on `/signup` or `/login` |
| `403` | `TURNSTILE_FAILED` | Expired, duplicate, or invalid `turnstileToken` (re-run verification) |
| `409` | — | Email already registered in this tenant project |
| `429` | `MFA_LOCKED` | Per-account MFA attempt limit hit (5 failures / 15 min) |
| `429` | — | Rate limit hit, 30s OTP resend cooldown, or max 5 invalid OTP attempts |
| `503` | `OTP_DELIVERY_FAILED` | Email providers failed (on Render Free, configure HTTPS port-443 relay) |

---

## Zero-Config Cloudflare Turnstile (Any Domain)

Integrated websites do **not** need to register every domain in Cloudflare individually:

```html
<script src="https://amygdala-api-37nt.onrender.com/amygdala-turnstile.js"></script>
<script>
  // Popup mode (default)
  const turnstileToken = await window.AmygdalaTurnstile.verify({
    apiKey: YOUR_PROJECT_API_KEY,
  });

  // Or redirect mode for strict popup blockers
  // window.AmygdalaTurnstile.verify({ apiKey: YOUR_PROJECT_API_KEY, mode: 'redirect' });
  // const token = window.AmygdalaTurnstile.consumeRedirectToken();
</script>
```

> [!TIP]
> Turnstile tokens are strictly **single-use**. Amygdala's `/verify-bot` returns the token **without** calling `siteverify` so `/v1/auth/signup` or `/v1/auth/login` consumes it exactly once, and omits `remoteip` so server-side proxies (like Cloudflare Pages Functions or Next.js API routes) work reliably. Always register your app's exact production origin (e.g. `https://myapp.pages.dev`) in the project's `allowed_origins` — wildcard `*` is rejected for popup/redirect origins.

---

## Cross-Domain Passkeys (WebAuthn)

WebAuthn binds every credential to a single **Relying Party ID (`rpId`)**. Because customer apps run on different domains (e.g., `*.pages.dev`, custom domains, `localhost`), Amygdala runs WebAuthn ceremonies on its own hosted `/passkey` origin — with credentials strictly isolated per project (`client_id`).

```html
<script src="https://amygdala-api-37nt.onrender.com/amygdala-passkey.js"></script>
<script>
  const { code } = await window.AmygdalaPasskey.login({ apiKey: YOUR_PROJECT_API_KEY });
  // Exchange the 60s single-use code on your backend at POST /v1/auth/passkey/exchange
</script>
```

Full architecture and trade-offs: [`docs/PASSKEYS_HOSTED_FLOW.md`](docs/PASSKEYS_HOSTED_FLOW.md).

---

## AI Agent Auth (OAuth 2.1 & MCP `2026-07-28`)

Amygdala acts as a standards-compliant **OAuth 2.1 Authorization Server** aligned with the **MCP Authorization specification revision `2026-07-28`**:

- **Design doc:** [`docs/MCP_AUTH_DESIGN_2026-07-28.md`](docs/MCP_AUTH_DESIGN_2026-07-28.md)
- **2-minute live demo script:** [`docs/MCP_DEMO_2MIN.md`](docs/MCP_DEMO_2MIN.md)
- **Protected example MCP server:** [`examples/mcp-server/server.ts`](examples/mcp-server/server.ts) (RFC 9728 `/.well-known/oauth-protected-resource`, `WWW-Authenticate` challenges, header-only Bearer tokens, live `/oauth/introspect` revocation checks)
- **Browser sign-in & CSRF-protected consent:** Real browsers sign in directly via `POST /oauth/login` and approve scopes with a `_csrf` cookie + hidden form field (`timingSafeEqual`) and a CSP `form-action` header scoped strictly to the exact validated callback origin — verified end-to-end with Playwright Chromium (`tests/phase7/14_browser_consent.playwright.test.ts`).
- **CIMD SSRF protection:** `https://` URLs with non-root path only, no IP literals/localhost, DNS lookup check blocking private/loopback/link-local/ULA/multicast IPs, redirects rejected, 64 KiB body cap, 5 s timeout, and exact `client_id` match.

---

## Custom User Profile Columns & OAuth Follow-Up

Developers can configure custom columns (e.g., `registration_number`, `phone_number`, `college`, `role`, `date_of_birth`) when creating a project or inside **Projects → Custom User Profile Columns**:

- **Supported types:** `text`, `number`, `phone`, `email`, `date`, `select` (with options) + required toggle.
- **Email Signup:** Send `{ ..., customData: { registration_number: "REG-101", phone_number: "+91 9876543210" } }`. Missing required fields return `400 CUSTOM_FIELDS_REQUIRED`.
- **Google / GitHub OAuth Follow-Up:** Since OAuth provides only basic identity (`email`, `name`), Amygdala appends `&profile_incomplete=true&missing_fields=...` when required columns are missing (and returns `profileComplete: false` + `missingRequiredFields` from `GET /v1/auth/me`). Your app redirects to a profile-completion step and saves remaining fields with `PATCH /v1/auth/me { customData: { ... } }` — zero data loss.
- **Zero Impact on Default Projects:** Projects with no custom columns configured (empty `custom_fields: []`) skip custom validation completely and produce unchanged OAuth redirects.
- **Project-Scoped Prompt:** The **Projects** tab shows a live **Project Integration Prompt** tailored to that project's columns, while **Documentation → AI Agent Prompt** stays the untouched static **Default Template**.

---

## Email Delivery & Light-Theme Templates

All outgoing emails (**Password Reset**, **Signup OTP**, **Login OTP**, and **Project OTP**) use a clean **light-theme HTML layout** (`color-scheme: light only`) clearly branded with both **Amygdala** and the calling **`projectName`**.

### Delivery Priority Pipeline

1. **`GMAIL_WEBAPP_URL`** (+ optional `GMAIL_WEBAPP_SECRET`) — HTTPS (port 443) via a 10-line Google Apps Script Web App running under your Gmail account. *Free, no custom domain, works on Render Free tier.*
2. **`BREVO_API_KEY`** — HTTPS (port 443) Brevo API (supports verified single-sender Gmail addresses).
3. **Gmail SMTP** (`smtp.gmail.com:465` SSL, then `587` STARTTLS) with short timeouts for local/VPS/paid hosts.
4. **Resend HTTPS API** (`onboarding@resend.dev` or verified custom `EMAIL_FROM`).

<details>
<summary><strong>10-line Google Apps Script HTTPS Relay (Recommended for Render Free Tier)</strong></summary>

1. Sign into [script.google.com](https://script.google.com) with your sender Gmail account and create a **New project**.
2. Paste into `Code.gs`:

   ```javascript
   function doPost(e) {
     try {
       var data = JSON.parse(e.postData.contents);
       var expected = PropertiesService.getScriptProperties().getProperty('SECRET');
       if (expected && data.secret !== expected) {
         return ContentService.createTextOutput(JSON.stringify({ ok: false, error: 'Unauthorized' }))
           .setMimeType(ContentService.MimeType.JSON);
       }
       GmailApp.sendEmail(data.to, data.subject, data.text, {
         name: data.name || 'Amygdala Security',
         htmlBody: data.html,
       });
       return ContentService.createTextOutput(JSON.stringify({ ok: true }))
         .setMimeType(ContentService.MimeType.JSON);
     } catch (err) {
       return ContentService.createTextOutput(JSON.stringify({ ok: false, error: String(err) }))
         .setMimeType(ContentService.MimeType.JSON);
     }
   }
   ```

3. Add Script Property `SECRET` in **Project Settings**.
4. Deploy as **Web app** (**Execute as:** `Me`, **Who has access:** `Anyone`).
5. Add `GMAIL_WEBAPP_URL` and `GMAIL_WEBAPP_SECRET` in Render → **Environment**.

</details>

---

## Developer Console & Platform Admin

The built-in console (`/` or `/test`) includes:

- **Light theme by default** for first-time visitors (with zero-flash Dark/Light toggle persisted in `localStorage`).
- **Compact single-viewport auth card** with side-by-side Google/GitHub OAuth, password show/hide toggle, OTP verification, and Cloudflare Turnstile.
- **Auto-redirect to Projects** immediately after creating and copying a new API key, jumping straight to **Custom User Profile Columns** and the **Project Integration Prompt**.
- **Owner-only Platform Admin Console** for viewing/blocking/unblocking/archiving/exporting users registered directly on Amygdala (`client_id IS NULL`).
- **Complete cross-account state wipe** on logout and user switching so no previous account's DOM or project data persists.
- **Full Documentation Suite** (`Overview`, static `AI Agent Prompt`, `Quick Start`, `Integration Guide`, `API Endpoints`, `Code Switcher`, `JWT Verification`, `Error Reference`).

---

## Security Architecture

| Control | Implementation |
|---|---|
| **Password Hashing** | Argon2id |
| **Tenant-Bound Access Tokens** | RS256 2048-bit RSA, `typ: "at+jwt"`, `aud` = project ID / `amygdala-console` / MCP `resource`, unique `jti`, `sid` family binding, user `client_id` membership check |
| **Exact-Origin & Console Auth** | Strict exact-origin matching (no `localhost`/`onrender.com` substring bypasses, no wildcard `*` redirects or credentials), `/console/auth` origin & `Referer` checks, verified-email owner quota |
| **Verified DB TLS & Transactions** | PostgreSQL TLS verification enabled by default (`rejectUnauthorized: true`), automatically pinning official bundled **Supabase Root 2021 CA** (`src/db/certs/supabase-prod-ca-2021.crt`) on `.supabase.com` / `.supabase.co` hosts (or custom `DATABASE_SSL_CA`); real single-connection `withTransaction()` on multi-step writes; fail-fast `schema_migrations` tracking |
| **Zero-Downtime Key Rotation** | RFC 7638 JWK thumbprint `kid` derived per key; JWKS publishes active + `JWT_PREVIOUS_PUBLIC_KEYS` during overlap |
| **Atomic Refresh & OAuth State** | Transactional `SELECT ... FOR UPDATE` refresh rotation with family-wide reuse detection; atomic Redis `GETDEL` OAuth `state` consumption |
| **OAuth MFA, ID Token & Verified Linking** | Validates Google `id_token` claims (`iss`, `aud`, `exp`, `sub`, `email`); enforces TOTP MFA challenge on Google/GitHub login when enrolled & allowed; refuses auto-linking unverified provider emails to existing accounts |
| **Hardened TOTP MFA** | AES-256-GCM encrypted secrets at rest (`MFA_ENCRYPTION_KEY`), `mfa_pending_secret` until confirmed, re-auth to replace/disable (`403 REAUTH_REQUIRED`), 10 hashed single-use recovery codes, step replay guard, single-use `mfaToken` `jti`, per-account Redis lockout (`429 MFA_LOCKED`) |
| **Atomic OTP Verification** | `crypto.randomInt` CSPRNG 6-digit codes, SHA-256 hashed, `timingSafeEqual`, atomic SQL attempt increment & single-use consumption |
| **Passkeys (WebAuthn)** | `@simplewebauthn/server` v14, per-project `client_id` scoping, atomic expiring single-use challenges, 60s single-use handoff code exchange |
| **OAuth 2.1 + CIMD (MCP `2026-07-28`)** | Mandatory PKCE `S256`, RFC 8707 `resource` audience binding, RFC 9207 `iss` parameter, browser sign-in + CSRF-protected consent (`_csrf` cookie + hidden field, CSP `form-action` scoped strictly to validated callback origin), SSRF-hardened CIMD fetcher, cascading revocation & RFC 7662 introspection |
| **Security Policy & Passwordless CI** | See [`SECURITY.md`](SECURITY.md) for vulnerability reporting and full control summary. CI uses `POSTGRES_HOST_AUTH_METHOD: trust` with zero hardcoded test passwords |
| **Bot Defense & Rate Limiting** | Server-verified Cloudflare Turnstile + Redis sliding window (`100 req / 15 min` global, `20 req / 15 min` auth routes) |
| **Append-Only Audit Log** | `security_audit_logs` protected by Postgres `BEFORE UPDATE OR DELETE` trigger, recursive secret redaction, `X-Request-Id` correlation |
| **Zero Runtime DDL** | Schema managed strictly via SQL migrations (`001`–`019`), enforced by automated test |
| **HTTP & Log Hardening** | Helmet (CSP, HSTS, `X-Frame-Options: DENY`), `Cache-Control: no-store` on auth routes, SHA-256 hashed API keys, strict Zod validation, and `pino-http` header + query redaction (`authorization`, `x-api-key`, `cookie`, `api_key`, `token`, `turnstile_token`, `passkey_code`, `code`, `code_verifier`, `code_challenge`, `access_token`, `refresh_token`, `mfa_token`) |

---

## Operations, Load Test & Proof

- **Threat Model (STRIDE):** [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- **Load Test Results:** [`docs/LOAD_TEST_RESULTS.md`](docs/LOAD_TEST_RESULTS.md) — 2,000 requests across 4 endpoints at concurrency 25 (`local-express-with-in-memory-redis-shim`, Node `v20.20.1`): **0.00% error rate**, **p50 13.1–29.0 ms**, **p95 16.0–43.4 ms**, **854–1,853 RPS**.
- **Two-Minute MCP Demo:** [`docs/MCP_DEMO_2MIN.md`](docs/MCP_DEMO_2MIN.md)
- **Live Endpoints Verified:** `/ready` returns `{"status":"ready","checks":{"postgres":"ok","redis":"ok"}}`, `/.well-known/oauth-authorization-server` advertises `S256`, RFC 9207 `iss`, and CIMD support, and `/.well-known/jwks.json` publishes the active RFC 7638 thumbprint `kid`.
- **Running Tests (17 isolated behaviour & E2E suites — CI runs automatically via [`.github/workflows/ci.yml`](.github/workflows/ci.yml) on Postgres 16, Redis 7 & Playwright Chromium, plus Python SDK `pytest`):**

```bash
# Runs EVERY test file under tests/ in isolated processes (requires disposable Postgres & Redis)
TEST_DATABASE_URL="postgres://postgres@127.0.0.1:5432/amygdala_test" \
TEST_REDIS_URL="redis://127.0.0.1:6379" \
DATABASE_SSL_MODE=disable \
npm test

# Run Python SDK tests
python -m pytest sdk/python/tests/test_client.py -q

# Re-run load benchmark locally (or set TARGET_URL for staging)
npx tsx scripts/load-test.ts
```

---

## Deployment (Render / Docker)

### Docker (Recommended)

The multi-stage [`Dockerfile`](Dockerfile) builds TypeScript, copies SQL migrations and `src/db/certs/supabase-prod-ca-2021.crt` into `./dist/db`, sets `NODE_ENV=production`, and runs migrations automatically on startup:

1. Create a **Web Service** on [render.com](https://render.com) connected to `YaswanthKumarMallela01/Amygdala-api`.
2. Select **Environment: Docker** (`Build Context: .`).
3. Configure all required [Environment Variables](#environment-variables) (plus `GMAIL_WEBAPP_URL` / `GMAIL_WEBAPP_SECRET` or `BREVO_API_KEY` on Free tier).
4. Deploy — migrations `001`–`019` apply automatically inside fail-fast transactions tracked in `schema_migrations`, with verified TLS against the bundled Supabase Root 2021 CA.

### Node.js Build

- **Build Command:** `npm ci && npm run build`
- **Start Command:** `npm run migrate && npm start`

---

## Project Structure

```text
Amygdala/
├── src/
│   ├── index.ts                                  # Server entrypoint
│   ├── app.ts                                    # Express app, CSP/Helmet, /config, /verify-bot, /reset-password
│   ├── config/env.ts                             # Zod-validated environment config
│   ├── db/
│   │   ├── client.ts                             # Verified-TLS PostgreSQL pool (Supabase Root CA) & withTransaction()
│   │   ├── migrate.ts                            # Transactional fail-fast runner tracked in schema_migrations
│   │   ├── certs/
│   │   │   └── supabase-prod-ca-2021.crt         # Official Supabase Root 2021 CA for strict TLS verification
│   │   └── migrations/                           # 001_initial.sql … 019_phase7_oauth21_mcp.sql
│   │       ├── 001_initial.sql
│   │       ├── 002_add_user_id_to_api_clients.sql
│   │       ├── 003_add_name_to_users.sql
│   │       ├── 004_multi_tenant_partition.sql
│   │       ├── 005_oauth_multi_tenant.sql
│   │       ├── 006_projects_metadata.sql
│   │       ├── 007_soft_delete_past_users.sql
│   │       ├── 008_user_blocking_and_session_links.sql
│   │       ├── 009_session_expiry_policy.sql
│   │       ├── 010_login_otp_and_nullable_session_client.sql
│   │       ├── 011_signup_otp_pending.sql
│   │       ├── 012_project_otp_challenges.sql
│   │       ├── 013_project_mfa_and_session_reason.sql
│   │       ├── 014_custom_profile_fields.sql
│   │       ├── 015_phase5_mfa_hardening.sql
│   │       ├── 016_phase5_consolidate_schema.sql
│   │       ├── 017_phase5_audit_log.sql
│   │       ├── 018_phase6_passkeys.sql
│   │       └── 019_phase7_oauth21_mcp.sql
│   ├── middleware/
│   │   ├── api-key.ts                            # x-api-key + console auth + per-client CORS
│   │   ├── auth.ts                               # Single-query JWT (aud/typ/client_id), block & revocation loader
│   │   ├── rate-limit.ts                         # Redis sliding window limiter
│   │   ├── request-id.ts                         # X-Request-Id generation & pino-http correlation
│   │   ├── turnstile.ts                          # TURNSTILE_REQUIRED / TURNSTILE_FAILED enforcement
│   │   └── validate.ts                           # Zod request validator
│   ├── routes/
│   │   ├── oauth.ts                              # OAuth 2.1 AS (/oauth/authorize, /token, /revoke, /introspect)
│   │   └── v1/auth/
│   │       ├── index.ts                          # Route aggregator
│   │       ├── signup.ts                         # /signup, /signup/verify-otp, /signup/resend-otp
│   │       ├── login.ts                          # /login, /login/verify-otp, /login/resend-otp
│   │       ├── otp.ts                            # /otp/request, /otp/verify, /otp/resend
│   │       ├── passkey.ts                        # WebAuthn passkeys + hosted handoff exchange
│   │       ├── agents.ts                         # AI agent grant listing & instant revocation
│   │       ├── refresh.ts                        # /refresh (rotation + expiresAt + user)
│   │       ├── logout.ts                         # /logout (manual_revoked)
│   │       ├── forgot-password.ts                # /forgot-password
│   │       ├── reset-password.ts                 # /reset-password
│   │       ├── me.ts                             # GET / PATCH (customData merge) / DELETE (archive)
│   │       ├── keys.ts                           # /keys CRUD with quota enforcement
│   │       ├── projects.ts                       # Projects, settings, customFields, block, disable-mfa, .xlsx export
│   │       ├── admin.ts                          # Owner-only Platform Admin routes
│   │       ├── jwks.ts                           # /.well-known/jwks.json
│   │       ├── mfa/ (enroll.ts, verify.ts)       # Pending secret, re-auth, recovery codes, replay & lockout
│   │       └── oauth/ (google.ts, github.ts)     # Multi-tenant OAuth + profile gap hash
│   ├── services/
│   │   ├── audit.service.ts                      # Append-only security audit writer with redaction
│   │   ├── block.service.ts                      # User/email blocking + distinct revoke messages
│   │   ├── cimd.service.ts                       # SSRF-guarded Client ID Metadata Document fetcher
│   │   ├── cloudflare.service.ts                 # Optional Turnstile hostname sync
│   │   ├── custom-fields.service.ts              # Custom column validation & lossless merge
│   │   ├── email.service.ts                      # Light-theme templates + HTTPS/SMTP relays
│   │   ├── jwt.service.ts                        # RS256 tenant-bound tokens, RFC 7638 kid & JWKS overlap
│   │   ├── mfa-crypto.service.ts                 # AES-256-GCM TOTP secret encryption & recovery codes
│   │   ├── oauth21.service.ts                    # PKCE S256, RFC 8414/8707/9207, grants & revocation
│   │   ├── otp.service.ts                        # Atomic SQL OTP verification (signup, login & project)
│   │   ├── passkey.service.ts                    # @simplewebauthn/server + atomic single-use challenges
│   │   ├── password.service.ts                   # Argon2id hash/verify
│   │   ├── redis.service.ts                      # Redis client, login/MFA attempts & revoked sid cache
│   │   ├── session-policy.service.ts             # TTL expiry & same-device session superseding
│   │   ├── token.service.ts                      # Refresh token creation, rotation & revocation
│   │   ├── turnstile.service.ts                  # Cloudflare siteverify + diagnostics
│   │   └── oauth/ (account-link.service.ts, google.service.ts, github.service.ts)
│   ├── types/index.ts                            # Express & domain TypeScript interfaces
│   └── utils/ (cookies.ts, crypto.ts, key-quota.ts, logger.ts, origins.ts)
├── .github/workflows/ci.yml                      # CI: build, 17 TS/PG/Redis/Playwright suites & Python pytest
├── docs/                                         # Passkeys, MCP 2026-07-28, Threat Model, Load Test & Demo
├── examples/mcp-server/server.ts                 # Protected MCP 2026-07-28 example server
├── tests/                                        # 17 suites across phase1/, phase2/, phase5/, phase6/ & phase7/
├── sdk/python/                                   # Official Python SDK (amygdala-auth)
├── scripts/                                      # create-api-client.ts, load-test.ts & run-tests.mjs
├── AGENT_INTEGRATION_PROMPT.md                   # Static copy-paste AI integration prompt
├── SECURITY.md                                   # Security policy & vulnerability reporting
├── test-client.html                              # Developer Console & Platform Admin UI
├── index.html                                    # Standalone multi-tenant client demo
├── Dockerfile                                    # Multi-stage Docker build (copies migrations & CA cert)
├── .env.example                                  # Safe environment variable template
├── package.json
└── tsconfig.json
```

---

## License

MIT
