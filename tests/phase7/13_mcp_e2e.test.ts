import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import express from 'express';

const pair = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
process.env.DATABASE_URL = 'postgres://dummy:dummy@localhost:5432/dummy';
process.env.GOOGLE_CLIENT_ID = 'dummy';
process.env.GOOGLE_CLIENT_SECRET = 'dummy';
process.env.GOOGLE_REDIRECT_URI = 'https://example.com/cb';
process.env.GITHUB_CLIENT_ID = 'dummy';
process.env.GITHUB_CLIENT_SECRET = 'dummy';
process.env.GITHUB_REDIRECT_URI = 'https://example.com/cb';
process.env.TURNSTILE_SITE_KEY = 'dummy';
process.env.TURNSTILE_SECRET_KEY = 'dummy';
process.env.RESEND_API_KEY = 're_dummy_12345';
process.env.JWT_PRIVATE_KEY = pair.privateKey;
process.env.JWT_PUBLIC_KEY = pair.publicKey;
process.env.REDIS_URL = 'redis://localhost:6379';
process.env.APP_BASE_URL = 'http://127.0.0.1:0';

async function listenEphemeral(app: express.Express): Promise<{ server: http.Server; baseUrl: string }> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as any;
  return { server, baseUrl: `http://127.0.0.1:${addr.port}` };
}

test('Phase 7.13 E2E: connect -> discover -> consent (PKCE+iss) -> call tool -> revoke -> call fails', async () => {
  const oauthSvc = await import('../../src/services/oauth21.service');
  const { createMcpServerApp } = await import('../../examples/mcp-server/server');

  // Lightweight in-memory backing store exercising the exact OAuth 2.1 + MCP server logic over real HTTP
  const grants = new Map<string, { revoked: boolean; clientId: string; userId: string; resource: string; scopes: string[] }>();
  const codes = new Map<string, { grantId: string; clientId: string; redirectUri: string; resource: string; scopes: string[]; challenge: string; used: boolean }>();
  const tokens = new Map<string, { grantId: string; revoked: boolean }>();
  const auditEvents: string[] = [];

  const asApp = express();
  asApp.use(express.json());
  asApp.use(express.urlencoded({ extended: false }));

  let asBaseUrl = '';
  asApp.get('/.well-known/oauth-authorization-server', (_req, res) => {
    res.json(oauthSvc.buildAuthorizationServerMetadata(asBaseUrl));
  });
  asApp.get('/.well-known/jwks.json', (_req, res) => {
    const pub = crypto.createPublicKey(pair.publicKey).export({ format: 'jwk' });
    res.json({ keys: [{ ...pub, alg: 'RS256', use: 'sig', kid: 'test-kid' }] });
  });
  asApp.post('/oauth/authorize', (req, res) => {
    const { client_id, redirect_uri, resource, scope, code_challenge, code_challenge_method, state } = req.body;
    assert.equal(code_challenge_method, 'S256');
    const grantId = crypto.randomUUID();
    const scopes = oauthSvc.parseRequestedScopes(scope);
    const code = crypto.randomBytes(24).toString('base64url');
    grants.set(grantId, { revoked: false, clientId: client_id, userId: 'user-123', resource, scopes });
    codes.set(code, { grantId, clientId: client_id, redirectUri: redirect_uri, resource, scopes, challenge: code_challenge, used: false });
    auditEvents.push('oauth.grant_created');
    const redirectUrl = oauthSvc.appendAuthResponseParams(redirect_uri, { code, ...(state ? { state } : {}) }, asBaseUrl);
    res.json({ grantId, code, redirectUrl, iss: asBaseUrl });
  });
  asApp.post('/oauth/token', (req, res) => {
    const { grant_type, code, client_id, redirect_uri, code_verifier, resource } = req.body;
    assert.equal(grant_type, 'authorization_code');
    const row = codes.get(code);
    if (!row || row.used || row.clientId !== client_id || row.redirectUri !== redirect_uri || row.resource !== resource) {
      return res.status(400).json({ error: 'invalid_grant' });
    }
    if (!oauthSvc.verifyPkceS256(code_verifier, row.challenge)) {
      return res.status(400).json({ error: 'invalid_grant' });
    }
    row.used = true;
    const issued = oauthSvc.signOAuthAccessToken({
      privateKeyPem: pair.privateKey,
      publicKeyPem: pair.publicKey,
      issuer: asBaseUrl,
      userId: 'user-123',
      clientId: row.clientId,
      resource: row.resource,
      grantId: row.grantId,
      scopes: row.scopes,
    });
    tokens.set(issued.jti, { grantId: row.grantId, revoked: false });
    auditEvents.push('oauth.token_issued');
    res.json({ access_token: issued.accessToken, token_type: 'Bearer', expires_in: 900, scope: row.scopes.join(' ') });
  });
  asApp.post('/oauth/introspect', (req, res) => {
    const token = String(req.body?.token || '');
    const expectedResource = String(req.body?.resource || '');
    try {
      const payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
      const tok = tokens.get(payload.jti);
      const grant = tok ? grants.get(tok.grantId) : null;
      if (!tok || !grant || tok.revoked || grant.revoked) return res.json({ active: false });
      if (expectedResource && payload.aud !== expectedResource) return res.json({ active: false });
      return res.json({ active: true, sub: payload.sub, aud: payload.aud, scope: payload.scope, grant_id: payload.grant_id });
    } catch {
      return res.json({ active: false });
    }
  });
  asApp.delete('/v1/auth/agents/grants/:grantId', (req, res) => {
    const g = grants.get(req.params.grantId);
    if (!g) return res.status(404).json({ error: 'Not found' });
    g.revoked = true;
    for (const t of tokens.values()) {
      if (t.grantId === req.params.grantId) t.revoked = true;
    }
    auditEvents.push('oauth.grant_revoked');
    res.json({ active: false });
  });

  const asServer = await listenEphemeral(asApp);
  asBaseUrl = asServer.baseUrl;

  let mcpBaseUrl = '';
  const mcpServerObj = { url: '' };
  const mcpApp = createMcpServerApp({
    resourceUri: () => mcpServerObj.url,
    authServerIssuer: asBaseUrl,
    publicKeyPem: pair.publicKey,
  });
  const mcpServer = await listenEphemeral(mcpApp);
  mcpBaseUrl = mcpServer.baseUrl;
  mcpServerObj.url = `${mcpBaseUrl}/mcp`;

  try {
    // 1. Connect unauthenticated -> 401 with RFC 9728 WWW-Authenticate header
    const unauth = await fetch(`${mcpBaseUrl}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'MCP-Protocol-Version': '2026-07-28' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'echo_note', arguments: { text: 'hello' } } }),
    });
    assert.equal(unauth.status, 401);
    const wwwAuth = unauth.headers.get('www-authenticate') || '';
    assert.match(wwwAuth, /resource_metadata=/);

    // 2. Discover Protected Resource Metadata + Authorization Server Metadata
    const prm = await fetch(`${mcpBaseUrl}/.well-known/oauth-protected-resource`).then((r) => r.json());
    assert.deepEqual(prm.authorization_servers, [asBaseUrl]);
    const asm = await fetch(`${asBaseUrl}/.well-known/oauth-authorization-server`).then((r) => r.json());
    assert.deepEqual(asm.code_challenge_methods_supported, ['S256']);
    assert.equal(asm.client_id_metadata_document_supported, true);
    assert.equal(asm.authorization_response_iss_parameter_supported, true);

    // 3. Consent (PKCE S256 + RFC 8707 resource + RFC 9207 iss) + Token Exchange
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    const consentRes = await fetch(asm.authorization_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_id: 'https://demo-agent.example.com/client.json',
        redirect_uri: 'https://demo-agent.example.com/callback',
        resource: `${mcpBaseUrl}/mcp`,
        scope: 'mcp:tools:list mcp:tools:call',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: 'xyz-123',
      }),
    }).then((r) => r.json());
    assert.equal(consentRes.iss, asBaseUrl);
    const parsedCb = new URL(consentRes.redirectUrl);
    assert.equal(parsedCb.searchParams.get('iss'), asBaseUrl);
    assert.equal(parsedCb.searchParams.get('state'), 'xyz-123');

    const tokenRes = await fetch(asm.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: consentRes.code,
        client_id: 'https://demo-agent.example.com/client.json',
        redirect_uri: 'https://demo-agent.example.com/callback',
        code_verifier: verifier,
        resource: `${mcpBaseUrl}/mcp`,
      }),
    }).then((r) => r.json());
    assert.ok(tokenRes.access_token);

    // Query-string tokens MUST be rejected per OAuth 2.1 §5
    const qsAttempt = await fetch(`${mcpBaseUrl}/mcp?access_token=${encodeURIComponent(tokenRes.access_token)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'MCP-Protocol-Version': '2026-07-28' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    });
    assert.equal(qsAttempt.status, 401);

    // 4. Call MCP tool with Bearer token -> 200 OK
    const callOk = await fetch(`${mcpBaseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tokenRes.access_token}`,
        'MCP-Protocol-Version': '2026-07-28',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'echo_note', arguments: { text: 'protected by Amygdala' } },
      }),
    });
    assert.equal(callOk.status, 200);
    const bodyOk = await callOk.json();
    assert.equal(bodyOk.result.content[0].text, 'Echo: protected by Amygdala');

    // 5. Revoke grant -> subsequent tool call fails with 401 immediately
    const revokeRes = await fetch(`${asBaseUrl}/v1/auth/agents/grants/${consentRes.grantId}`, { method: 'DELETE' });
    assert.equal(revokeRes.status, 200);

    const callAfterRevoke = await fetch(`${mcpBaseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tokenRes.access_token}`,
        'MCP-Protocol-Version': '2026-07-28',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'echo_note', arguments: { text: 'should fail' } },
      }),
    });
    assert.equal(callAfterRevoke.status, 401);
    assert.deepEqual(auditEvents, ['oauth.grant_created', 'oauth.token_issued', 'oauth.grant_revoked']);
  } finally {
    asServer.server.close();
    mcpServer.server.close();
  }
});
