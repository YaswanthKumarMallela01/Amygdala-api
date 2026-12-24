# Two-Minute Demo: Phase 7 — AI Agent Auth (MCP Rev `2026-07-28`)

This script demonstrates Amygdala acting as an **OAuth 2.1 Authorization Server** protecting an **MCP `2026-07-28` server** with PKCE `S256`, RFC 8707 Resource Indicators, RFC 9207 `iss` validation, CIMD SSRF guards, and instant grant revocation.

## 0:00 – 0:20 | Prove It Works End-to-End Right Now

Run the automated real-HTTP end-to-end test:

```bash
npx tsx --test tests/phase7/13_mcp_e2e.test.ts
```

What you'll see:
- `pass 1` (~300 ms) exercising **two live HTTP servers** (Amygdala OAuth 2.1 AS + Example MCP Server):
  1. Unauthenticated `POST /mcp` returns **`401 Unauthorized`** with `WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource"`.
  2. Client discovers **RFC 9728** Protected Resource Metadata and **RFC 8414** Authorization Server Metadata (`S256`, `client_id_metadata_document_supported: true`, `authorization_response_iss_parameter_supported: true`).
  3. User approves consent with PKCE `S256` and `resource` indicator; redirect includes RFC 9207 `iss`.
  4. Agent exchanges code → gets RS256 `at+jwt` bound to `aud = resource`. Query-string token attempt is **rejected (`401`)**. Bearer header call to `echo_note` **succeeds (`200 OK`, `"Echo: protected by Amygdala"`)**.
  5. User revokes grant via `DELETE /v1/auth/agents/grants/:grantId`. Repeating the exact same tool call with the still-unexpired JWT **fails immediately (`401 Unauthorized`)**.

## 0:20 – 0:50 | Inspect Live Discovery Metadata

Once deployed on Render:

```bash
curl -s https://amygdala-api-37nt.onrender.com/.well-known/oauth-authorization-server | jq .
```

Highlight:
- `code_challenge_methods_supported: ["S256"]`
- `authorization_response_iss_parameter_supported: true`
- `client_id_metadata_document_supported: true`
- `jwks_uri`, `revocation_endpoint`, `introspection_endpoint`

## 0:50 – 1:25 | Run the Example MCP Server Locally

```bash
AMYGDALA_ISSUER="https://amygdala-api-37nt.onrender.com" \
AMYGDALA_PUBLIC_KEY="$(cat public.pem)" \
MCP_PORT=4100 \
npx tsx examples/mcp-server/server.ts
```

Trigger the RFC 9728 challenge:

```bash
curl -i -X POST http://127.0.0.1:4100/mcp \
  -H "Content-Type: application/json" \
  -H "MCP-Protocol-Version: 2026-07-28" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Point out `HTTP/1.1 401` + `WWW-Authenticate: Bearer resource_metadata="http://127.0.0.1:4100/.well-known/oauth-protected-resource"`.

## 1:25 – 2:00 | Show CIMD SSRF Guards & Audit Trail

Run the CIMD SSRF security test suite:

```bash
npx tsx --test tests/phase7/11_cimd_ssrf.test.ts
```

Highlight that `http://`, localhost, IP literals, RFC 1918 / link-local (`169.254.169.254`), redirects (`302`), >64 KiB responses, and mismatched `client_id` payloads are all blocked before consent can ever render.

To view or revoke real user grants against the deployed API:

```bash
# List active & revoked AI agent grants
curl -H "Authorization: Bearer <CONSOLE_ACCESS_TOKEN>" \
  https://amygdala-api-37nt.onrender.com/console/auth/agents/grants

# Revoke a grant immediately
curl -X DELETE -H "Authorization: Bearer <CONSOLE_ACCESS_TOKEN>" \
  https://amygdala-api-37nt.onrender.com/console/auth/agents/grants/<GRANT_ID>
```
