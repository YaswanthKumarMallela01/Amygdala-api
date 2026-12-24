import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

const pair = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL || 'postgres://postgres:amygdala_test@127.0.0.1:5432/amygdala_test';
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
process.env.APP_BASE_URL = 'https://amygdala.test';

test('Phase 7.12 behaviour: revokeGrantCascade immediately revokes grant, access token, and refresh token (real Postgres)', async () => {
  const { query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  const { createGrantAndAuthCode, revokeGrantCascade } = await import('../../src/services/oauth21.service');
  await runMigrations();

  const uId = (await query("INSERT INTO users (email, name, email_verified, client_id) VALUES ($1, 'G', true, NULL) RETURNING id", [`grant-${crypto.randomUUID()}@example.com`])).rows[0].id;
  try {
    const { grantId } = await createGrantAndAuthCode({
      userId: uId,
      clientId: 'https://agent.example/client.json',
      clientName: 'Grant Test Agent',
      redirectUri: 'https://agent.example/cb',
      resource: 'https://mcp.example/mcp',
      scopes: ['mcp:tools:call', 'offline_access'],
      codeChallenge: 'x'.repeat(43),
    });

    const jti = crypto.randomUUID();
    const rtHash = crypto.randomBytes(16).toString('hex');
    await query(
      `INSERT INTO oauth_access_tokens (jti, grant_id, user_id, client_id, resource, scopes, expires_at)
       VALUES ($1, $2, $3, 'https://agent.example/client.json', 'https://mcp.example/mcp', ARRAY['mcp:tools:call'], now() + interval '15 minutes')`,
      [jti, grantId, uId]
    );
    await query(
      `INSERT INTO oauth_refresh_tokens (token_hash, grant_id, user_id, client_id, resource, scopes, expires_at)
       VALUES ($1, $2, $3, 'https://agent.example/client.json', 'https://mcp.example/mcp', ARRAY['offline_access'], now() + interval '30 days')`,
      [rtHash, grantId, uId]
    );

    // Another user CANNOT revoke this grant
    const denied = await revokeGrantCascade(grantId, crypto.randomUUID());
    assert.equal(denied, false);

    // Owner revokes -> grant, access token, and refresh token all revoked
    const ok = await revokeGrantCascade(grantId, uId);
    assert.equal(ok, true);

    const gRow = await query('SELECT revoked_at FROM oauth_agent_grants WHERE id = $1', [grantId]);
    const tRow = await query('SELECT revoked_at FROM oauth_access_tokens WHERE jti = $1', [jti]);
    const rRow = await query('SELECT revoked_at FROM oauth_refresh_tokens WHERE token_hash = $1', [rtHash]);
    assert.ok(gRow.rows[0].revoked_at);
    assert.ok(tRow.rows[0].revoked_at);
    assert.ok(rRow.rows[0].revoked_at);
  } finally {
    await query('DELETE FROM users WHERE id = $1', [uId]);
  }
});
