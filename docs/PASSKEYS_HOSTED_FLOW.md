# Hosted Cross-Domain Passkeys (WebAuthn) — Design & Flow

## Why a Hosted Flow Is Required

WebAuthn strictly binds every passkey credential to a single **Relying Party ID (`rpId`)** — the registrable domain where `navigator.credentials.create()` / `.get()` executes.

A passkey registered on `amygdala-api-37nt.onrender.com` **cannot** be asserted directly inside browser JavaScript running on `dogear-32p.pages.dev` or any other customer domain. Browsers enforce this origin check at the OS/authenticator level to prevent phishing.

## How Amygdala Solves Multi-Domain Apps

Amygdala uses the same zero-DNS hosted pattern as `/verify-bot`:

1. **Single Hosted Ceremony Origin (`rpId`)**
   - Derived from `APP_BASE_URL` (e.g., `amygdala-api-37nt.onrender.com`).
   - Client apps load `https://amygdala-api-37nt.onrender.com/amygdala-passkey.js` and call:
     - `AmygdalaPasskey.login({ apiKey, mode: 'popup' | 'redirect', redirectUri })`
     - `AmygdalaPasskey.register({ apiKey, accessToken, mode: 'popup' | 'redirect' })`
2. **Origin Validation**
   - `/passkey` validates the caller's `origin` (popup) or `redirect_uri` (redirect) against the project's `allowed_origins` list in `api_clients`.
3. **Strict Per-Project Scoping (`client_id`)**
   - Every credential row in `webauthn_credentials` is keyed by `client_id` (`NULL` for the Amygdala Console itself).
   - Every challenge row in `webauthn_challenges` is bound to `(client_id, purpose, expires_at, used_at)` and consumed **atomically once** (`UPDATE ... WHERE used_at IS NULL AND expires_at > now() RETURNING`).
   - A passkey registered for Project A **cannot** authenticate into Project B, even though both share Amygdala's hosted `rpId`.
4. **Single-Use Handoff Code (Never Leaks Raw JWTs in URLs)**
   - On login success, `/passkey` emits a short-lived (60 s), single-use, SHA-256-hashed `passkey_code` via `postMessage({ type: 'amygdala:passkey', code })` to the exact validated `targetOrigin`, or via `#passkey_code=<code>` on redirect.
   - The client app's backend exchanges `{ code }` at `POST /v1/auth/passkey/exchange` (with `x-api-key`) to receive `{ accessToken, refreshToken, expiresAt, user }` bound to that project's `aud` and `typ: 'at+jwt'`.

## Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/amygdala-passkey.js` | Public | Browser helper script for popup/redirect ceremony |
| `GET` | `/passkey` | API key + validated origin | Hosted WebAuthn ceremony page |
| `POST` | `/v1/auth/passkey/register/options` | `x-api-key` + Bearer | Create single-use registration challenge |
| `POST` | `/v1/auth/passkey/register/verify` | `x-api-key` + Bearer | Verify attestation and store project-scoped credential |
| `POST` | `/v1/auth/passkey/login/options` | `x-api-key` | Create single-use authentication challenge |
| `POST` | `/v1/auth/passkey/login/verify` | `x-api-key` | Verify assertion; issue session or `handoffCode` |
| `POST` | `/v1/auth/passkey/exchange` | `x-api-key` | Exchange single-use `handoffCode` for tenant tokens |
| `GET` | `/v1/auth/passkey` | `x-api-key` + Bearer | List user's passkeys for this project |
| `DELETE` | `/v1/auth/passkey/:id` | `x-api-key` + Bearer | Delete a user's passkey for this project |

## Trade-Offs & Future Extension

- **Pros:** Works on any customer domain immediately (`*.pages.dev`, `localhost`, custom domains) with zero DNS records, zero RP ID migration when customers rename domains, and centralized authenticator security.
- **Alternative (Enterprise future option):** Dedicated per-project custom `rpId` when a tenant wants native embedded WebAuthn on their own domain (out of scope for this phase).
