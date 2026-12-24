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

test('Phase 5.4: deterministic AES-256-GCM tamper rejection, real wrong-key rejection, and legacy plaintext compat', async () => {
  const mfaCrypto = await import('../../src/services/mfa-crypto.service');
  const keyA = crypto.randomBytes(32);
  const keyB = crypto.randomBytes(32);
  const secret = authenticator.generateSecret();
  const encrypted = mfaCrypto.encryptMfaSecret(secret, keyA);

  assert.notEqual(encrypted, secret);
  assert.ok(encrypted.startsWith('enc:v1:'));
  assert.equal(mfaCrypto.decryptMfaSecret(encrypted, keyA), secret);

  // Deterministically flip byte 0 of decoded ciphertext (never last base64url char padding bits!)
  const parts = encrypted.split(':');
  const ctBuf = Buffer.from(parts[4], 'base64url');
  ctBuf[0] ^= 0xff;
  const tamperedCt = `${parts[0]}:${parts[1]}:${parts[2]}:${parts[3]}:${ctBuf.toString('base64url')}`;
  assert.throws(() => mfaCrypto.decryptMfaSecret(tamperedCt, keyA), 'Ciphertext bit flip must always fail GCM auth');

  // Deterministically flip byte 0 of decoded GCM auth tag
  const tagBuf = Buffer.from(parts[3], 'base64url');
  tagBuf[0] ^= 0xff;
  const tamperedTag = `${parts[0]}:${parts[1]}:${parts[2]}:${tagBuf.toString('base64url')}:${parts[4]}`;
  assert.throws(() => mfaCrypto.decryptMfaSecret(tamperedTag, keyA), 'Auth tag bit flip must always fail GCM auth');

  // Decrypting with a different key MUST throw
  assert.throws(() => mfaCrypto.decryptMfaSecret(encrypted, keyB), 'Wrong decryption key must fail GCM auth');

  // Legacy plaintext compatibility
  assert.equal(mfaCrypto.decryptMfaSecret('JBSWY3DPEHPK3PXP', keyA), 'JBSWY3DPEHPK3PXP');
});

test('Phase 5.4 behaviour: TOTP replay blocked, mfaToken single-use, and per-account lockout enforced (real Postgres + Redis)', async () => {
  const { query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  const { encryptMfaSecret } = await import('../../src/services/mfa-crypto.service');
  const { signMfaChallengeToken } = await import('../../src/services/jwt.service');
  const { clearMfaAttempts } = await import('../../src/services/redis.service');
  const { default: app } = await import('../../src/app');
  await runMigrations();

  const server = http.createServer(app);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;

  const secret = authenticator.generateSecret();
  const email = `totp-sec-${crypto.randomUUID()}@example.com`;
  const uRes = await query(
    'INSERT INTO users (email, name, email_verified, mfa_secret, client_id) VALUES ($1, $2, true, $3, NULL) RETURNING id',
    [email, 'TOTP Sec', encryptMfaSecret(secret)]
  );
  const userId = uRes.rows[0].id;

  try {
    await clearMfaAttempts(userId);
    const validCode = authenticator.generate(secret);
    const chal1 = signMfaChallengeToken(userId, null);

    // 1. First login verify succeeds
    const ok1 = await fetch(`${baseUrl}/console/auth/mfa/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${chal1.mfaToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: validCode }),
    });
    assert.equal(ok1.status, 200);

    // 2. Replaying SAME mfaToken + SAME code MUST fail
    const replayToken = await fetch(`${baseUrl}/console/auth/mfa/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${chal1.mfaToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: validCode }),
    });
    assert.ok(replayToken.status === 400 || replayToken.status === 401);

    // 3. Fresh mfaToken with SAME 30s TOTP code MUST fail (step replay protection)
    const chal2 = signMfaChallengeToken(userId, null);
    const replayStep = await fetch(`${baseUrl}/console/auth/mfa/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${chal2.mfaToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: validCode }),
    });
    assert.equal(replayStep.status, 400);

    // 4. Per-account lockout after 5 failed attempts from DIFFERENT IPs
    for (let i = 0; i < 5; i++) {
      const bad = await fetch(`${baseUrl}/console/auth/mfa/verify`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${chal2.mfaToken}`,
          'Content-Type': 'application/json',
          'x-forwarded-for': `203.0.113.${i + 10}`,
        },
        body: JSON.stringify({ code: '000000' === validCode ? '111111' : '000000' }),
      });
      if (i < 4) assert.equal(bad.status, 400);
      else assert.equal(bad.status, 429);
    }
    const locked = await fetch(`${baseUrl}/console/auth/mfa/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${chal2.mfaToken}`, 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.99' },
      body: JSON.stringify({ code: '999999' }),
    });
    assert.equal(locked.status, 429);
    assert.equal(((await locked.json()) as any).code, 'MFA_LOCKED');
  } finally {
    await clearMfaAttempts(userId);
    server.close();
    await query('DELETE FROM users WHERE id = $1', [userId]);
  }
});
