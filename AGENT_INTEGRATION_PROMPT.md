# Amygdala AI Agent Integration Prompt

Copy the prompt below and paste it into your AI coding assistant (Cursor, Claude Code, GitHub Copilot, ChatGPT, Antigravity, etc.) after adding `AMYGDALA_API_KEY` to your target project's `.env` file.

---

```text
You are integrating **Amygdala Auth-as-a-Service** into this project.

## 1. Environment & Base Configuration
- **Base URL:** `https://amygdala-api-37nt.onrender.com`
- **API Key env var:** `AMYGDALA_API_KEY` (already placed in `.env` — read it from environment variables only; NEVER hardcode any real API key in source code, docs, or git commits).
- **Mandatory Header** on every `/v1/auth/*` call (except public JWKS and OAuth callbacks):
  `x-api-key: <process.env.AMYGDALA_API_KEY>`
- Add `AMYGDALA_BASE_URL=https://amygdala-api-37nt.onrender.com` and `AMYGDALA_API_KEY=YOUR_API_KEY_HERE` to `.env.example`.
- If this is a frontend-only SPA, keep `x-api-key` scoped to your project's allowed origins; if this project has a backend (Next.js Route Handlers, Express, FastAPI, Flask, etc.), proxy `/v1/auth/*` calls server-side so `AMYGDALA_API_KEY` never ships in browser bundles.

## 2. Authentication Endpoints
All request/response bodies are JSON (`Content-Type: application/json`), errors return `{ "error": "..." }`.

### Credentials & Sessions
- `POST /v1/auth/signup` — Body: `{ email, password (min 8 chars), name?, turnstileToken }` -> `{ accessToken, refreshToken, expiresAt, user }` OR `{ otpRequired: true, signupOtpToken, projectName, maskedEmail, expiresInSeconds, message }` (when `requireSignupOtp` is enabled; always required on Amygdala Console)
- `POST /v1/auth/signup/verify-otp` — Body: `{ signupOtpToken, code }` (6 digits emailed server-side; activates account & returns `{ accessToken, refreshToken, expiresAt, user }`)
- `POST /v1/auth/signup/resend-otp` — Body: `{ signupOtpToken }` (30s cooldown; returns `{ projectName, maskedEmail, expiresInSeconds, message }`)
- `POST /v1/auth/login` — Body: `{ email, password, turnstileToken }` -> `{ accessToken, refreshToken, expiresAt, user }` OR `{ otpRequired: true, otpToken, projectName, maskedEmail, expiresInSeconds, message }` (when `requireLoginOtp` is enabled) OR `{ mfaRequired: true, mfaToken }`
- `POST /v1/auth/login/verify-otp` — Body: `{ otpToken, code }` (6 digits emailed server-side; never returned in API responses) -> `{ accessToken, refreshToken, expiresAt, user }` OR `{ mfaRequired: true, mfaToken }`
- `POST /v1/auth/login/resend-otp` — Body: `{ otpToken }` (30s cooldown; returns `{ projectName, maskedEmail, expiresInSeconds, message }`)
- `POST /v1/auth/otp/request` — Body: `{ email, purpose?, ttlMinutes? (1..30) }` (standalone on-demand project OTP using `x-api-key`) -> `{ otpRequired: true, otpToken, projectName, purpose, maskedEmail, expiresInSeconds, message }` (NEVER returns plaintext OTP)
- `POST /v1/auth/otp/verify` — Body: `{ otpToken, code }` (6 digits; strictly isolated to calling project) -> `{ verified: true, projectName, email, purpose, message }`
- `POST /v1/auth/otp/resend` — Body: `{ otpToken }` (30s cooldown; returns `{ projectName, purpose, maskedEmail, expiresInSeconds, message }`)
- `POST /v1/auth/refresh` — Body: `{ refreshToken }` -> rotates tokens & returns `{ accessToken, refreshToken }` (reuse of an old refresh token revokes the entire family!)
- `POST /v1/auth/logout` — Body: `{ refreshToken }` -> revokes refresh token

### Password Reset
- `POST /v1/auth/forgot-password` — Body: `{ email }` -> generic success message
- `POST /v1/auth/reset-password` — Body: `{ token, newPassword }`

### Profile (requires `Authorization: Bearer <accessToken>` + `x-api-key`)
- `GET /v1/auth/me` -> `{ id, email, name, email_verified, mfa_enabled, created_at }`
- `PATCH /v1/auth/me` — Body: `{ name }`
- `DELETE /v1/auth/me` -> revokes active credentials & sessions, and **archives the user's email and metadata into Amygdala's Past Users archive** (`past_users`) so email data is retained in Amygdala.

### TOTP MFA (requires `Authorization: Bearer <accessToken>` + `x-api-key`)
- `POST /v1/auth/mfa/enroll` -> `{ qrCode, secret }`
- `POST /v1/auth/mfa/verify` — Body: `{ code }` (6 digits; use `mfaToken` as Bearer during MFA login challenge)
- `DELETE /v1/auth/mfa/enroll` -> disables MFA

### Multi-Tenant OAuth 2.1 (Google PKCE & GitHub)
- Initiate by navigating the browser to:
  - `GET https://amygdala-api-37nt.onrender.com/v1/auth/oauth/google?api_key=<KEY>&redirect_uri=<URL_ENCODED_CALLBACK>`
  - `GET https://amygdala-api-37nt.onrender.com/v1/auth/oauth/github?api_key=<KEY>&redirect_uri=<URL_ENCODED_CALLBACK>`
- Ensure your callback origin is included in the API key's Allowed Origins list (or `*`).
- On success, Amygdala redirects back to `<redirect_uri>#access_token=<JWT>&refresh_token=<TOKEN>`.
- Parse `access_token` and `refresh_token` from `window.location.hash`, store them securely, and immediately clear the hash (`history.replaceState` / `window.location.hash = ''`).
- On failure, handle `#auth_error=<message>` cleanly and show a user-friendly error banner.

### Local RS256 JWT Verification (No DB Call Needed)
- **JWKS URL:** `https://amygdala-api-37nt.onrender.com/v1/auth/.well-known/jwks.json` (public, no `x-api-key` required)
- **Algorithm:** `RS256`
- **Issuer:** `"amygdala"`
- **Access token TTL:** `15m`
- **Claims:** `{ sub, email, name?, mfa_verified?, iat, exp, iss }`
- Verify signatures locally using `jose` (Node.js/TypeScript) or `PyJWT` / `amygdala-auth` (Python) with JWKS caching.

### Project Tenant Management (requires developer `Authorization: Bearer <accessToken>` + `x-api-key`)
- `GET /v1/auth/projects/:id/users` (includes `name`, `oauth_providers`, `is_blocked`, `blocked_reason`, `last_login_at`)
- `GET /v1/auth/projects/:id/past-users` (archived deleted accounts with retained email)
- `GET /v1/auth/projects/:id/sessions` (includes `user_name`, `oauth_providers`, `user_is_blocked`, `family_id`)
- `DELETE /v1/auth/projects/:id/sessions/:sessionId` (immediately revokes refresh tokens AND active access tokens carrying `sid`)
- `POST /v1/auth/projects/:id/users/:userId/block` — Body: `{ reason?, scope? }` (blocks user & revokes all sessions)
- `POST /v1/auth/projects/:id/users/:userId/unblock`
- `PATCH /v1/auth/projects/:id/settings` — Body: `{ sessionTtlMinutes (1..525600), revokeExistingSessions?, requireLoginOtp?, requireSignupOtp? }` (configures absolute session auto-expiry and per-project Email OTP policies; past logins on the same device are automatically superseded as `expired`)
- `GET /v1/auth/projects/:id/export.xlsx` (downloads multi-sheet Excel workbook: Overview, Users, Login Sessions, Past Users, Blocked Emails)
- `GET /v1/auth/projects/:id/stats` (includes `projectName`, `totalUsers`, `blockedUsers`, `activeSessions`, `loginsToday`, `totalPastUsers`, `sessionTtlMinutes`, `requireLoginOtp`, `requireSignupOtp`)

### OTP & MFA Challenge Handling (REQUIRED)
- Before asserting `data.accessToken` on `/signup` or `/login`, always check `data.otpRequired` and `data.mfaRequired`:
  - If `data.otpRequired === true`: show a 6-digit Email OTP input naming `data.projectName` and `data.maskedEmail`, submit `{ signupOtpToken | otpToken, code }` to `/signup/verify-otp` or `/login/verify-otp`, and wire a **Resend Code** button to the matching `/resend-otp` endpoint.
  - If `data.mfaRequired === true`: show a 6-digit TOTP Authenticator input and submit `{ code }` with `Authorization: Bearer <mfaToken>` to `POST /v1/auth/mfa/verify`.
  - Never throw `"Login response did not include an access token."` when `otpRequired` or `mfaRequired` is returned.
- For custom in-app verification (e.g., email confirmation, sensitive account actions), call `POST /v1/auth/otp/request`, display `data.projectName` + `data.maskedEmail`, and confirm via `POST /v1/auth/otp/verify`. All Amygdala emails are light-themed and display `projectName`.

### Blocked Users, Session Expiry & Live Revocation (REQUIRED)
- If an account is blocked in Amygdala, `/signup`, `/login`, `/refresh`, `/mfa/verify`, and `/v1/auth/me` return **HTTP `403`**:
  `{ "error": "This user has been blocked by Amygdala.", "code": "USER_BLOCKED_BY_AMYGDALA", "blockedBy": "Amygdala", "reason": "..." }`
- On Google/GitHub OAuth, Amygdala redirects to `<redirect_uri>#auth_error=This+user+has+been+blocked+by+Amygdala.&error_code=USER_BLOCKED_BY_AMYGDALA`.
- If a session is revoked, superseded by a newer login on the same device, or reaches the project's configured auto-expiry (`sessionTtlMinutes`), `/v1/auth/me` and `/v1/auth/refresh` return **HTTP `401`**:
  `{ "error": "Your session has expired or been revoked by Amygdala. Please sign in again.", "code": "SESSION_REVOKED" }`
- Login/signup/MFA/refresh responses include `expiresAt` (ISO timestamp) representing the absolute session expiration time.
- **Client requirement:** Validate active sessions via `GET /v1/auth/me` on app startup and window focus (not only local JWT decoding):
  - On `403 USER_BLOCKED_BY_AMYGDALA`: immediately clear tokens, sign the user out, and show `"This user has been blocked by Amygdala."` (plus `reason` if provided).
  - On `401 SESSION_REVOKED`: immediately clear tokens (do NOT loop refreshes) and redirect to login showing the returned message so the user signs in again.
- Always pass `name` on email signup when available and display `name` from `GET /v1/auth/me` (auto-populated from Google/GitHub OAuth).

## 3. Zero-Config Cloudflare Turnstile Bot Protection (Any Domain!)
- Works on **ANY website domain automatically** without registering each domain separately in Cloudflare!
- Load Amygdala's hosted helper script:
  ```html
  <script src="https://amygdala-api-37nt.onrender.com/amygdala-turnstile.js"></script>
  ```
- Obtain a real, genuine Cloudflare Turnstile token from Amygdala's already-whitelisted domain via popup:
  ```js
  const turnstileToken = await window.AmygdalaTurnstile.verify({
    apiKey: API_KEY, // public project key or fetched config
  });
  ```
  (Or redirect mode for strict popup blockers: `window.AmygdalaTurnstile.verify({ apiKey, mode: 'redirect' })`, then call `window.AmygdalaTurnstile.consumeRedirectToken()` after returning.)
- Ensure your site origin is included in your API key's Allowed Origins list (or `*`).
- Pass the token as `turnstileToken` on **Signup** (always required) and conditionally on **Login** (required after 3 failed attempts).

## 4. Token Storage & Silent Refresh Pattern
- Keep `accessToken` in memory (or short-lived state) whenever possible; avoid exposing tokens in URLs or logs.
- Implement a single HTTP client wrapper / interceptor that:
  1. Attaches `Authorization: Bearer <accessToken>` and `x-api-key` automatically.
  2. On HTTP `401`, calls `POST /v1/auth/refresh` **once** (queueing concurrent requests so the same rotating refresh token is never sent twice!).
  3. Retries the original request with the new `accessToken`, or clears session and redirects to `/login` if refresh fails.
- For server-rendered or backend-mediated web apps, store the refresh token in an `HttpOnly; Secure; SameSite=Lax` cookie.

## 5. Implementation Instructions
1. First inspect this repository's framework, language, package manager, and existing auth/env setup.
2. Add safe placeholders to `.env.example` (never echo the real `.env` value).
3. Implement a clean, typed Amygdala auth client module (plus backend JWT verification middleware if this project has a server).
4. Wire Signup and Login (handling `otpRequired` -> `/verify-otp` + `/resend-otp` showing `projectName`, AND `mfaRequired` -> `/mfa/verify`), optional standalone `/v1/auth/otp/*` verification, Google/GitHub OAuth + callback hash parsing, Logout, Forgot/Reset Password, and protected route guards.
5. Handle `400`, `401`, `403`, `409`, `429`, and `503` responses with clear user-facing error messages.
6. Run the project's build/type-check/tests to confirm everything compiles and works cleanly.
```
