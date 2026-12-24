# Amygdala AI Agent Auth Design — MCP Authorization Spec (`2026-07-28`)

## Reference Specification

- **Protocol:** Model Context Protocol (MCP) — Authorization Specification, revision **`2026-07-28`** (`modelcontextprotocol.io/specification`)
- **Transport:** Stateless HTTP transport (`MCP-Protocol-Version: 2026-07-28`, per-request `_meta`, no `Mcp-Session-Id` handshake required). STDIO transports remain outside HTTP OAuth.
- **Core Standards Referenced by Rev `2026-07-28`:**
  - **OAuth 2.1** (Authorization Code + mandatory PKCE `S256`; Section 5 Bearer header usage, no tokens in query strings)
  - **RFC 8414** — OAuth 2.0 Authorization Server Metadata (`/.well-known/oauth-authorization-server`)
  - **RFC 9728** — OAuth 2.0 Protected Resource Metadata (`/.well-known/oauth-protected-resource`, `WWW-Authenticate: Bearer resource_metadata="..."`)
  - **RFC 8707** — Resource Indicators for OAuth 2.0 (`resource` parameter binding `aud`)
  - **RFC 9207** — Authorization Server Issuer Identification (`iss` parameter in authorization responses, including errors)
  - **OAuth Client ID Metadata Documents (CIMD)** — primary client registration mechanism (replacing deprecated RFC 7591 DCR in rev `2026-07-28`)
  - **RFC 7009** — OAuth 2.0 Token Revocation (`POST /oauth/revoke`)

## Spec Requirement → Amygdala Design Mapping

| MCP Rev `2026-07-28` Requirement | Amygdala Implementation |
| --- | --- |
| Authorization Server Metadata discovery | `GET /.well-known/oauth-authorization-server` returns `issuer`, `authorization_endpoint`, `token_endpoint`, `revocation_endpoint`, `jwks_uri`, `response_types_supported: ["code"]`, `grant_types_supported: ["authorization_code", "refresh_token"]`, `code_challenge_methods_supported: ["S256"]`, `authorization_response_iss_parameter_supported: true`, `client_id_metadata_document_supported: true`, `scopes_supported`. |
| Mandatory PKCE (`S256`) | `GET /oauth/authorize` and `POST /oauth/authorize` reject missing `code_challenge` or any `code_challenge_method !== "S256"`. `POST /oauth/token` verifies `BASE64URL(SHA256(code_verifier)) === code_challenge` using `crypto.timingSafeEqual`. |
| Resource Indicators (RFC 8707) | `resource` canonical URI is required on `/oauth/authorize` and checked for exact match on `/oauth/token`. Issued RS256 access tokens (`typ: "at+jwt"`) bind `aud = resource` so tokens for MCP Server A cannot be replayed against MCP Server B. |
| Issuer Identification (RFC 9207) | Every authorization redirect (both success and error) includes `iss=<issuer>` so MCP clients can prevent mix-up attacks and key persisted credentials by issuer. |
| Client ID Metadata Documents (CIMD) | When `client_id` is an `https://` URL with a path component, `src/services/cimd.service.ts` fetches it with strict SSRF guards (HTTPS only, blocks loopback/private/link-local IPs & DNS resolutions, disables HTTP redirects, 64 KiB body cap, 5 s timeout) and verifies `doc.client_id === client_id`, `doc.client_name`, and exact `redirect_uri` membership. |
| Consent Screen & Least-Privilege Scopes | `GET /oauth/authorize` renders a clear HTML consent screen displaying the agent's `client_name`, `client_id` (URL/domain), target `resource`, and requested scopes (`mcp:tools:list`, `mcp:tools:call`, `mcp:resources:read`, `offline_access`). |
| Token Usage (OAuth 2.1 §5) | MCP servers accept access tokens strictly from `Authorization: Bearer <token>` (never query parameters). |
| Protected Resource Metadata (RFC 9728) | Example MCP server (`examples/mcp-server/server.ts`) exposes `GET /.well-known/oauth-protected-resource` with `authorization_servers: [AMYGDALA_ISSUER]`, and returns `401` with `WWW-Authenticate: Bearer resource_metadata="..."` when unauthenticated or revoked. |
| Per-Agent Grant Visibility & Instant Revocation | Every approved consent creates an `oauth_agent_grants` row and logs `oauth.grant_created` in `security_audit_logs`. Users view grants via `GET /v1/auth/agents/grants` and revoke via `DELETE /v1/auth/agents/grants/:grantId` (or RFC 7009 `POST /oauth/revoke`), immediately marking the grant and associated tokens revoked so subsequent MCP tool calls fail with `401`. |

## Data Model (`019_phase7_oauth21_mcp.sql`)

- `oauth_clients` — Optional pre-registered static OAuth clients (`client_id`, `client_name`, `redirect_uris`, `allowed_scopes`).
- `oauth_agent_grants` — Persistent user-to-agent delegation record (`id`, `user_id`, `client_id`, `client_name`, `resource`, `scopes`, `created_at`, `last_used_at`, `revoked_at`).
- `oauth_authorization_codes` — Single-use, 5-minute codes (`code_hash`, `grant_id`, `user_id`, `client_id`, `redirect_uri`, `resource`, `scopes`, `code_challenge`, `code_challenge_method`, `expires_at`, `used_at`).
- `oauth_access_tokens` — Tracked issued JTIs (`jti`, `grant_id`, `user_id`, `client_id`, `resource`, `scopes`, `expires_at`, `revoked_at`) enabling instant revocation checking on introspection / MCP resource calls.
- `oauth_refresh_tokens` — Rotating refresh tokens bound to `grant_id`, `resource`, and `scopes`.

## Security Controls

1. **No open redirects:** `redirect_uri` is validated for exact match against the CIMD document or registered `oauth_clients` entry before issuing any redirect.
2. **SSRF defense for CIMD:** HTTPS only, no userinfo/credentials in URL, no IP literals, DNS lookup checked against all RFC 1918 / loopback / link-local / ULA / multicast / unspecified ranges (IPv4 & IPv6), HTTP redirects rejected, 64 KiB streaming body cap, 5 s abort timeout.
3. **Single-use authorization codes:** Consumed atomically with `UPDATE ... WHERE used_at IS NULL AND expires_at > now() RETURNING`.
4. **Audience & type separation:** Issued agent tokens use `typ: "at+jwt"`, `aud: <resource>`, `azp: <client_id>`, `grant_id: <grantId>`, `scope: "<space-delimited scopes>"`, and unique `jti`. They cannot be used as console tokens (`aud: "amygdala-console"`) or MFA/OTP challenge tokens.
5. **Audit trail:** Every grant creation, token issuance, and revocation is recorded in the append-only `security_audit_logs` table.

## Deferred / Out of Scope

- Enterprise-Managed Authorization extension (`io.modelcontextprotocol/enterprise-managed-authorization`) is noted in rev `2026-07-28` and deferred as out of scope.
- Deprecated Dynamic Client Registration (RFC 7591) is intentionally omitted; CIMD and pre-registered clients cover MCP clients.
