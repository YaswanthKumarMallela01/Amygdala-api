<div align="center">

<img src="fevicon.png" alt="Amygdala" width="76" height="76" />

# Amygdala

**Production-grade Multi-Tenant Authentication-as-a-Service API**

Drop-in authentication infrastructure with RS256 JWTs, refresh token rotation, Google &amp; GitHub OAuth 2.1 (PKCE), per-project Email OTP &amp; TOTP MFA, custom user profile columns, zero-config Cloudflare Turnstile bot protection, and real-time session control.

[![Version](https://img.shields.io/badge/version-v1.1.0-1f6b5c.svg)](package.json)
[![Node.js](https://img.shields.io/badge/Node.js-18+-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.x-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Express](https://img.shields.io/badge/Express-4.x-000000?logo=express)](https://expressjs.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Supabase-4169E1?logo=postgresql&logoColor=white)](https://supabase.com/)
[![Redis](https://img.shields.io/badge/Redis-Upstash-DC382D?logo=redis&logoColor=white)](https://upstash.com/)
[![Python SDK](https://img.shields.io/badge/SDK-amygdala--auth-3776AB?logo=python&logoColor=white)](sdk/python/README.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-0f1e1b.svg)](package.json)

[**Live API**](https://amygdala-api-37nt.onrender.com) · [**Developer Dashboard**](https://amygdala-api-37nt.onrender.com/test) · [**Client Demo**](https://amygdala-api-37nt.onrender.com/client) · [**AI Agent Prompt**](AGENT_INTEGRATION_PROMPT.md) · [**Python SDK**](sdk/python/README.md) · [**JWKS**](https://amygdala-api-37nt.onrender.com/v1/auth/.well-known/jwks.json) · [**GitHub**](https://github.com/YaswanthKumarMallela01/Amygdala-api)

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
- [Custom User Profile Columns & OAuth Follow-Up](#custom-user-profile-columns--oauth-follow-up)
- [Email Delivery & Light-Theme Templates](#email-delivery--light-theme-templates)
- [Developer Console & Platform Admin](#developer-console--platform-admin)
- [Security Architecture](#security-architecture)
- [Deployment (Render / Docker)](#deployment-render--docker)
- [Project Structure](#project-structure)
- [License](#license)

---

## Why Amygdala?

Building secure, multi-tenant authentication from scratch means maintaining password hashing, key rotation, OAuth PKCE callbacks, bot defense, email OTPs, session revocation, and user archiving for every app you ship.

With **Amygdala**, you integrate once:

1. Create a **project / API key** in the Developer Dashboard (default **3 free keys** per developer; unlimited for configured owner emails).
2. Copy the **project-specific AI Agent Integration Prompt** right inside **Projects** — or use the static **Default Template** in **Documentation**.
3. Pass `x-api-key` on every `/v1/auth/*` request and verify **RS256 JWTs** locally against the public **JWKS** endpoint.

---

## Key Features

| Category | Capabilities |
|---|---|
| **Multi-Tenant Isolation** | Each API key acts as an isolated tenant with its own user directory, sessions, policies, and archived users. The same email can register independently in different projects. |
| **Credentials & Tokens** | Argon2id password hashing, 15-minute RS256 access JWTs with `sid` session family binding, rotating opaque refresh tokens, and family-wide reuse/theft detection. |
| **OAuth 2.1 (PKCE)** | Multi-tenant Google (Authorization Code + PKCE S256) and GitHub sign-in with dynamic `redirect_uri`, automatic user name extraction, and hash token delivery. |
| **Email OTP (Signup, Login & Standalone)** | CSPRNG 6-digit OTPs (SHA-256 hashed, timing-safe comparison, max 5 attempts, 30s cooldown) for first-time signup (`requireSignupOtp`), repeat login (`requireLoginOtp`), and custom project actions (`POST /v1/auth/otp/{request,verify,resend}`). Every response includes `projectName` and ISO `expiresAt`. |
| **Per-Project Authenticator (TOTP) MFA** | RFC 6238 TOTP enrollment (QR + secret) and login challenges (`scope: 'mfa'`, `purpose: 'mfa_pending'`, 10-min TTL). Independent `requireMfa` project toggle and one-click **Reset MFA** per user. |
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
│   /v1/auth/*       /console/auth/*     /config     /verify-bot       │
│   (Project Key)    (Same-Origin UI)    (Policy)    (Turnstile)       │
└───────┬──────────────────┬──────────────────┬──────────────┬─────────┘
        │                  │                  │              │
        ▼                  ▼                  ▼              ▼
  PostgreSQL            Redis           HTTPS Email      Cloudflare
  (Supabase)          (Upstash)         Relays (443)     Turnstile
  • api_clients       • rate limits     • Gmail WebApp   • siteverify
  • users             • login attempts  • Brevo API
  • past_users        • revoked sid     • Gmail SMTP
  • refresh_tokens                      • Resend API
  • tenant_login_sessions
  • blocked_emails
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
| **Database** | PostgreSQL (Supabase) with idempotent SQL migrations (`001`–`014`) |
| **Cache & Rate Limit** | Redis (Upstash) via `ioredis` & `rate-limit-redis` |
| **Cryptography & Auth** | Argon2id · RS256 2048-bit RSA JWT (`jsonwebtoken`) · `otplib` (TOTP) · `qrcode` |
| **Bot Defense** | Cloudflare Turnstile (hosted zero-config `/verify-bot`) |
| **Email Transport** | Google Apps Script HTTPS Relay · Brevo API · Nodemailer (Gmail SMTP) · Resend |
| **Exports & Validation** | `exceljs` (`.xlsx` workbooks) · `zod` request/env validation |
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
- **Health Check:** `http://localhost:3000/health`

---

## Environment Variables

See [`.env.example`](.env.example) for the complete template. Never commit real secrets.

| Variable | Required | Purpose |
|---|---|---|
| `DATABASE_URL` | Yes | PostgreSQL connection string (Supabase) |
| `REDIS_URL` | Yes | Redis connection string (Upstash) |
| `APP_BASE_URL` | Yes | Public base URL of your Amygdala instance |
| `PORT` | No | Server port (default: `3000`) |
| `JWT_PRIVATE_KEY` | Yes | RS256 private key PEM (`\n`-escaped newlines supported) |
| `JWT_PUBLIC_KEY` | Yes | RS256 public key PEM (`\n`-escaped newlines supported) |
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
| `GET` | `/config` | Optional `x-api-key` / `?api_key=` | Returns `turnstileSiteKey`, `hostedTurnstileUrl`, `hostedTurnstileScript`, `projectName?`, `emailOtpEnabled`, `signupOtpEnabled`, `loginOtpEnabled`, `mfaEnabled`, `turnstileRequiredOnSignup`, `turnstileRequiredOnLogin`, and `customFields` |
| `GET` | `/v1/auth/.well-known/jwks.json` | None | Public RSA JWKS for zero-DB local JWT verification |
| `GET` | `/amygdala-turnstile.js` | None | Drop-in browser helper for hosted zero-config Turnstile |
| `GET` | `/verify-bot` | `?api_key=` + `origin` or `redirect_uri` | Hosted Cloudflare Turnstile verification page |
| `GET` | `/reset-password` | None | Hosted light-friendly password reset page |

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
| `401` | `MFA_TOKEN_EXPIRED` | MFA challenge JWT expired (10-min TTL) |
| `401` | `MFA_TOKEN_INVALID` | Missing, tampered, wrong-issuer, or cross-project MFA challenge token |
| `403` | `USER_BLOCKED_BY_AMYGDALA` | Account/email blocked by Amygdala (includes optional `reason`) |
| `403` | `TURNSTILE_REQUIRED` | Missing `turnstileToken` on `/signup` or `/login` |
| `403` | `TURNSTILE_FAILED` | Expired, duplicate, or invalid `turnstileToken` (re-run verification) |
| `409` | — | Email already registered in this tenant project |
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
> Turnstile tokens are strictly **single-use**. Amygdala's `/verify-bot` returns the token **without** calling `siteverify` so `/v1/auth/signup` or `/v1/auth/login` consumes it exactly once, and omits `remoteip` so server-side proxies (like Cloudflare Pages Functions or Next.js API routes) work reliably.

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
| **Access Tokens** | RS256 2048-bit RSA, 15-min default lifetime, bound to session family (`sid`) |
| **Refresh Tokens** | SHA-256 hashed opaque tokens, rotation with family-wide reuse detection |
| **MFA Challenge Tokens** | RS256, `issuer: 'amygdala'`, `scope: 'mfa'`, `purpose: 'mfa_pending'`, 10-min TTL, project-bound |
| **OTP Codes** | `crypto.randomInt` CSPRNG 6-digit codes, SHA-256 hashed, `timingSafeEqual`, max 5 attempts |
| **Bot Defense** | Server-verified Cloudflare Turnstile on signup and login |
| **Rate Limiting** | Redis-backed sliding window (`100 req / 15 min` global, `20 req / 15 min` on sensitive auth routes) |
| **HTTP Hardening** | Helmet (CSP, HSTS, `X-Frame-Options: DENY`), `Cache-Control: no-store` on auth routes |
| **API Keys & Logging** | SHA-256 hashed keys, per-client CORS origins, Pino redaction of tokens, keys, cookies & secrets |
| **Input Validation** | Strict Zod schemas on every request and environment variable |
| **Client Deterrence** | Capture-phase context-menu and DevTools shortcut deterrence across auth and dashboard views (UX layer only; all authorization stays strictly server-side) |

---

## Deployment (Render / Docker)

### Docker (Recommended)

The multi-stage [`Dockerfile`](Dockerfile) builds TypeScript, copies SQL migrations into `./dist/db/migrations`, sets `NODE_ENV=production`, and runs migrations automatically on startup:

1. Create a **Web Service** on [render.com](https://render.com) connected to `YaswanthKumarMallela01/Amygdala-api`.
2. Select **Environment: Docker** (`Build Context: .`).
3. Configure all required [Environment Variables](#environment-variables) (plus `GMAIL_WEBAPP_URL` / `GMAIL_WEBAPP_SECRET` or `BREVO_API_KEY` on Free tier).
4. Deploy — migrations `001`–`014` apply automatically on boot.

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
│   │   ├── client.ts                             # PostgreSQL pool
│   │   ├── migrate.ts                            # Idempotent migration runner (with dist/ fallback)
│   │   └── migrations/                           # 001_initial.sql … 014_custom_profile_fields.sql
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
│   │       └── 014_custom_profile_fields.sql
│   ├── middleware/
│   │   ├── api-key.ts                            # x-api-key + console auth + per-client CORS
│   │   ├── auth.ts                               # Single-query JWT, block, revocation & profile loader
│   │   ├── rate-limit.ts                         # Redis sliding window limiter
│   │   ├── turnstile.ts                          # TURNSTILE_REQUIRED / TURNSTILE_FAILED enforcement
│   │   └── validate.ts                           # Zod request validator
│   ├── routes/v1/auth/
│   │   ├── index.ts                              # Route aggregator
│   │   ├── signup.ts                             # /signup, /signup/verify-otp, /signup/resend-otp
│   │   ├── login.ts                              # /login, /login/verify-otp, /login/resend-otp
│   │   ├── otp.ts                                # /otp/request, /otp/verify, /otp/resend
│   │   ├── refresh.ts                            # /refresh (rotation + expiresAt + user)
│   │   ├── logout.ts                             # /logout (manual_revoked)
│   │   ├── forgot-password.ts                    # /forgot-password
│   │   ├── reset-password.ts                     # /reset-password
│   │   ├── me.ts                                 # GET / PATCH (customData merge) / DELETE (archive)
│   │   ├── keys.ts                               # /keys CRUD with quota enforcement
│   │   ├── projects.ts                           # Projects, settings, customFields, block, disable-mfa, .xlsx export
│   │   ├── admin.ts                              # Owner-only Platform Admin routes
│   │   ├── jwks.ts                               # /.well-known/jwks.json
│   │   ├── mfa/ (enroll.ts, verify.ts)           # TOTP enroll & Bearer/body verify
│   │   └── oauth/ (google.ts, github.ts)         # Multi-tenant OAuth + profile gap hash
│   ├── services/
│   │   ├── block.service.ts                      # User/email blocking + distinct revoke messages
│   │   ├── cloudflare.service.ts                 # Optional Turnstile hostname sync
│   │   ├── custom-fields.service.ts              # Custom column validation & lossless merge
│   │   ├── email.service.ts                      # Light-theme templates + HTTPS/SMTP relays
│   │   ├── jwt.service.ts                        # RS256 access/MFA challenge tokens & JWKS
│   │   ├── otp.service.ts                        # Signup, login & standalone project OTP logic
│   │   ├── password.service.ts                   # Argon2id hash/verify
│   │   ├── redis.service.ts                      # Redis client, login attempts & revoked sid cache
│   │   ├── session-policy.service.ts             # TTL expiry & same-device session superseding
│   │   ├── token.service.ts                      # Refresh token creation, rotation & revocation
│   │   ├── turnstile.service.ts                  # Cloudflare siteverify + diagnostics
│   │   └── oauth/ (google.service.ts, github.service.ts)
│   ├── types/index.ts                            # Express & domain TypeScript interfaces
│   └── utils/ (cookies.ts, crypto.ts, key-quota.ts, logger.ts)
├── sdk/python/                                   # Official Python SDK (amygdala-auth)
├── scripts/create-api-client.ts                  # CLI API client generator
├── AGENT_INTEGRATION_PROMPT.md                   # Static copy-paste AI integration prompt
├── test-client.html                              # Developer Console & Platform Admin UI
├── index.html                                    # Standalone multi-tenant client demo
├── Dockerfile                                    # Multi-stage Docker build
├── .env.example                                  # Safe environment variable template
├── package.json
└── tsconfig.json
```

---

## License

MIT
