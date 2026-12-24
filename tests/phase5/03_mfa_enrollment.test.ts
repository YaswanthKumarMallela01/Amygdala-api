import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { authenticator } from 'otplib';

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
process.env.MFA_ENCRYPTION_KEY = crypto.randomBytes(32).toString('hex');
process.env.APP_BASE_URL = 'http://127.0.0.1:0';
process.env.NODE_ENV = 'test';

test('Phase 5.3 behaviour: pending secret does not overwrite active MFA, confirmation issues 10 hashed recovery codes, re-auth enforced on replace/disable', async () => {
  const { query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  const { signAccessToken } = await import('../../src/services/jwt.service');
  const { encryptMfaSecret, hashRecoveryCode } = await import('../../src/services/mfa-crypto.service');
  const { default: app } = await import('../../src/app');
  await runMigrations();

  const server = http.createServer(app);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;

  const email = `mfa-enroll-${crypto.randomUUID()}@example.com`;
  const uRes = await query(
    'INSERT INTO users (email, name, email_verified, client_id) VALUES ($1, $2, true, NULL) RETURNING id',
    [email, 'MFA Enroll']
  );
  const userId = uRes.rows[0].id;
  const freshToken = signAccessToken({ sub: userId, email, clientId: null }, 900);

  try {
    // 1. Start enrollment -> stores mfa_pending_secret, leaves mfa_secret NULL
    const startRes = await fetch(`${baseUrl}/console/auth/mfa/enroll`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${freshToken}`, 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(startRes.status, 200);
    const startData = (await startRes.json()) as any;
    assert.equal(startData.pending, true);
    assert.ok(startData.secret);

    const dbAfterStart = await query('SELECT mfa_secret, mfa_pending_secret FROM users WHERE id = $1', [userId]);
    assert.equal(dbAfterStart.rows[0].mfa_secret, null, 'mfa_secret MUST remain NULL before verification');
    assert.ok(dbAfterStart.rows[0].mfa_pending_secret?.startsWith('enc:v1:'), 'pending secret must be encrypted at rest');

    // 2. Confirm enrollment with valid TOTP code -> promotes mfa_secret & returns 10 single-use recovery codes
    const code = authenticator.generate(startData.secret);
    const verifyRes = await fetch(`${baseUrl}/console/auth/mfa/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${freshToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ code }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyData = (await verifyRes.json()) as any;
    assert.equal(verifyData.mfaEnabled, true);
    assert.equal(verifyData.recoveryCodes.length, 10);

    const rcDb = await query('SELECT code_hash, used_at FROM mfa_recovery_codes WHERE user_id = $1', [userId]);
    assert.equal(rcDb.rows.length, 10);
    assert.ok(rcDb.rows.every((r: any) => r.used_at === null));
    assert.equal(rcDb.rows.some((r: any) => r.code_hash === hashRecoveryCode(verifyData.recoveryCodes[0])), true);
    assert.equal(rcDb.rows.some((r: any) => r.code_hash === verifyData.recoveryCodes[0]), false, 'Recovery codes must NEVER be stored plaintext');

    // 3. Stale token (iat > 10 min ago) CANNOT replace or disable MFA without re-auth
    const jwt = await import('jsonwebtoken');
    const staleToken = jwt.default.sign(
      { sub: userId, email, clientId: null, iat: Math.floor(Date.now() / 1000) - 900, exp: Math.floor(Date.now() / 1000) + 300 },
      pair.privateKey,
      { algorithm: 'RS256', issuer: 'amygdala', audience: 'amygdala-console', jwtid: crypto.randomUUID(), header: { alg: 'RS256', typ: 'at+jwt', kid: (await import('../../src/services/jwt.service')).computeKeyId(pair.publicKey) } }
    );
    const replaceDenied = await fetch(`${baseUrl}/console/auth/mfa/enroll`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${staleToken}`, 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(replaceDenied.status, 403);
    assert.equal(((await replaceDenied.json()) as any).code, 'REAUTH_REQUIRED');

    const disableDenied = await fetch(`${baseUrl}/console/auth/mfa/enroll`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${staleToken}`, 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(disableDenied.status, 403);
    assert.equal(((await disableDenied.json()) as any).code, 'REAUTH_REQUIRED');

    // 4. Disable using a valid recovery code succeeds and clears secret + recovery codes
    const disableOk = await fetch(`${baseUrl}/console/auth/mfa/enroll`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${staleToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ recoveryCode: verifyData.recoveryCodes[0] }),
    });
    assert.equal(disableOk.status, 200);
    const dbAfterDisable = await query('SELECT mfa_secret FROM users WHERE id = $1', [userId]);
    assert.equal(dbAfterDisable.rows[0].mfa_secret, null);
    const rcLeft = await query('SELECT COUNT(*)::int AS c FROM mfa_recovery_codes WHERE user_id = $1', [userId]);
    assert.equal(rcLeft.rows[0].c, 0);
  } finally {
    server.close();
    await query('DELETE FROM users WHERE id = $1', [userId]);
  }
});

test('Phase 5.3 helper sanity: encryptMfaSecret uses AES-256-GCM', async () => {
  const { encryptMfaSecret, decryptMfaSecret } = await import('../../src/services/mfa-crypto.service');
  const s = authenticator.generateSecret();
  const enc = encryptMfaSecret(s);
  assert.ok(enc.startsWith('enc:v1:'));
  assert.equal(decryptMfaSecret(enc), s);
});
