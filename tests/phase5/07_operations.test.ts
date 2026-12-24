import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';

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

test('Phase 5.7 behaviour: security_audit_logs rejects UPDATE and DELETE at PostgreSQL trigger level', async () => {
  const { query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  await runMigrations();

  const inserted = await query(
    `INSERT INTO security_audit_logs (request_id, event_type, outcome, metadata)
     VALUES ($1, 'test.immutable', 'success', '{}'::jsonb) RETURNING id`,
    [crypto.randomUUID()]
  );
  const id = inserted.rows[0].id;

  await assert.rejects(
    () => query("UPDATE security_audit_logs SET event_type = 'tampered' WHERE id = $1", [id]),
    /append-only|forbidden/i
  );
  await assert.rejects(
    () => query('DELETE FROM security_audit_logs WHERE id = $1', [id]),
    /append-only|forbidden/i
  );
});

test('Phase 5.7 behaviour: /ready returns 200 with live Postgres & Redis checks and echoes X-Request-Id', async () => {
  const { default: app } = await import('../../src/app');
  const server = http.createServer(app);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;

  try {
    const reqId = `req-${crypto.randomUUID()}`;
    const res = await fetch(`${baseUrl}/ready`, { headers: { 'x-request-id': reqId } });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-request-id'), reqId);
    const body = (await res.json()) as any;
    assert.equal(body.status, 'ready');
    assert.equal(body.checks.postgres, 'ok');
    assert.equal(body.checks.redis, 'ok');
  } finally {
    server.close();
  }
});

test('Phase 5.7: audit.service.ts redacts sensitive metadata keys before persisting', async () => {
  const mod = await import('../../src/services/audit.service');
  const clean = mod.sanitizeAuditMetadata({
    event: 'login_ok',
    password: 'super-secret-password',
    token: 'eyJhbGciOi...',
    otp: '123456',
    apiKey: 'amy_live_xyz',
    recoveryCode: 'AAAA-BBBB-CCCC',
    mfa_secret: 'JBSWY3DPEHPK3PXP',
    nested: { authorization: 'Bearer abc', safe: 'ok' },
  });
  assert.equal(clean.event, 'login_ok');
  assert.equal(clean.password, '[REDACTED]');
  assert.equal(clean.token, '[REDACTED]');
  assert.equal(clean.otp, '[REDACTED]');
  assert.equal(clean.apiKey, '[REDACTED]');
  assert.equal(clean.recoveryCode, '[REDACTED]');
  assert.equal(clean.mfa_secret, '[REDACTED]');
  assert.equal((clean.nested as any).authorization, '[REDACTED]');
  assert.equal((clean.nested as any).safe, 'ok');
});
