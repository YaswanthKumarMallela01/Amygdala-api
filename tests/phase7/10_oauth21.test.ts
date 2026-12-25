import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';

const pair = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL || 'postgres://postgres@127.0.0.1:5432/amygdala_test';
process.env.DATABASE_SSL_MODE = 'disable';
process.env.REDIS_URL = process.env.TEST_REDIS_URL || 'redis://127.0.0.1:6379';
process.env.GOOGLE_CLIENT_ID = 'dummy';
process.env.GOOGLE_CLIENT_SECRET = 'dummy';
process.env.GOOGLE_REDIRECT_URI = 'https://amygdala.test/v1/auth/oauth/google/callback';
process.env.GITHUB_CLIENT_ID = 'dummy';
process.env.GITHUB_CLIENT_SECRET = 'dummy';
process.env.GITHUB_REDIRECT_URI = 'https://amygdala.test/v1/auth/oauth/github/callback';
process.env.TURNSTILE_SITE_KEY = 'dummy';
process.env.TURNSTILE_SECRET_KEY = 'dummy';
process.env.RESEND_API_KEY = 're_dummy_12345';
process.env.JWT_PRIVATE_KEY = pair.privateKey;
process.env.JWT_PUBLIC_KEY = pair.publicKey;
process.env.APP_BASE_URL = 'https://amygdala.example.com';

test('Phase 7.10: PKCE S256 verifier matches challenge and rejects wrong verifier', async () => {
  const oauthSvc = await import('../../src/services/oauth21.service');
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  assert.equal(oauthSvc.verifyPkceS256(verifier, challenge), true);
  assert.equal(oauthSvc.verifyPkceS256(verifier + 'x', challenge), false);
  assert.equal(oauthSvc.verifyPkceS256('short', challenge), false);
});

test('Phase 7.10: metadata endpoint serves PKCE S256, RFC 9207 iss, CIMD, and revocation endpoints over HTTP', async () => {
  const { default: app } = await import('../../src/app');
  const server = http.createServer(app);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;

  try {
    const res = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    assert.equal(res.status, 200);
    const meta = (await res.json()) as any;
    assert.equal(meta.issuer, 'https://amygdala.example.com');
    assert.deepEqual(meta.code_challenge_methods_supported, ['S256']);
    assert.equal(meta.authorization_response_iss_parameter_supported, true);
    assert.equal(meta.client_id_metadata_document_supported, true);
    assert.equal(meta.authorization_endpoint, 'https://amygdala.example.com/oauth/authorize');
    assert.equal(meta.token_endpoint, 'https://amygdala.example.com/oauth/token');
    assert.equal(meta.revocation_endpoint, 'https://amygdala.example.com/oauth/revoke');
    assert.equal(meta.introspection_endpoint, 'https://amygdala.example.com/oauth/introspect');

    // /oauth/authorize rejects missing PKCE S256
    const badPkce = await fetch(`${baseUrl}/oauth/authorize?response_type=code&client_id=x&redirect_uri=https://x.test/cb&resource=https://x.test/mcp`);
    assert.equal(badPkce.status, 400);
    assert.equal(((await badPkce.json()) as any).error, 'invalid_request');
  } finally {
    server.close();
  }
});

test('Phase 7.10: OAuth 2.1 tables exist after migrations (real Postgres)', async () => {
  const { query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  await runMigrations();
  const tables = ['oauth_clients', 'oauth_agent_grants', 'oauth_authorization_codes', 'oauth_access_tokens', 'oauth_refresh_tokens'];
  for (const t of tables) {
    const r = await query('SELECT to_regclass($1) AS name', [`public.${t}`]);
    assert.equal(r.rows[0].name, t, `Expected table ${t} to exist`);
  }
});
