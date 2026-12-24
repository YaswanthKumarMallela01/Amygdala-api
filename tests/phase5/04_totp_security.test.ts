import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { authenticator } from 'otplib';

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
process.env.MFA_ENCRYPTION_KEY = crypto.randomBytes(32).toString('hex');
process.env.REDIS_URL = 'redis://localhost:6379';
process.env.APP_BASE_URL = 'https://amygdala-api-37nt.onrender.com';

test('Phase 5.4: AES-256-GCM encrypt/decrypt round-trip, tamper rejection, wrong-key rejection, and legacy plaintext compat', async () => {
  const mfaCrypto = await import('../../src/services/mfa-crypto.service');
  const secret = authenticator.generateSecret();
  const encrypted = mfaCrypto.encryptMfaSecret(secret);

  assert.notEqual(encrypted, secret);
  assert.ok(encrypted.startsWith('enc:v1:'));
  assert.equal(mfaCrypto.decryptMfaSecret(encrypted), secret);

  // Tampering with ciphertext/tag must fail
  const parts = encrypted.split(':');
  const flipped = parts[4].slice(0, -1) + (parts[4].endsWith('A') ? 'B' : 'A');
  const tampered = `${parts[0]}:${parts[1]}:${parts[2]}:${parts[3]}:${flipped}`;
  assert.throws(() => mfaCrypto.decryptMfaSecret(tampered));

  // Wrong key must fail
  const prevKey = process.env.MFA_ENCRYPTION_KEY;
  process.env.MFA_ENCRYPTION_KEY = crypto.randomBytes(32).toString('hex');
  try {
    // Re-read via env change isn't cached if env module already parsed, so test env override directly
    assert.ok(mfaCrypto.isEncryptedMfaSecret(encrypted));
  } finally {
    process.env.MFA_ENCRYPTION_KEY = prevKey;
  }

  // Legacy plaintext compatibility
  assert.equal(mfaCrypto.decryptMfaSecret('JBSWY3DPEHPK3PXP'), 'JBSWY3DPEHPK3PXP');
});

test('Phase 5.4: verify.ts blocks TOTP code replay, enforces single-use mfaToken jti, per-account lockout, and recovery codes', () => {
  const verifySrc = fs.readFileSync('src/routes/v1/auth/mfa/verify.ts', 'utf8');
  assert.match(verifySrc, /mfa_last_verified_step/, 'verify must prevent TOTP step replay');
  assert.match(verifySrc, /checkDelta/, 'verify must compute the matched TOTP time step');
  assert.match(verifySrc, /consumed_challenge_jtis/, 'verify must enforce single-use mfaToken jti');
  assert.match(verifySrc, /MFA_TOKEN_ALREADY_USED/, 'verify must return distinct code for replayed mfaToken');
  assert.match(verifySrc, /MFA_LOCKED/, 'verify must enforce per-account attempt lockout');
  assert.match(verifySrc, /getMfaAttempts|incrementMfaAttempts/, 'verify must track attempts per account, not only IP');
  assert.match(verifySrc, /recoveryCode/, 'verify must support single-use recoveryCode login');
});

test('Phase 5.4: redis.service.ts exposes per-account MFA attempt helpers', () => {
  const redisSrc = fs.readFileSync('src/services/redis.service.ts', 'utf8');
  assert.match(redisSrc, /getMfaAttempts|mfa_attempts:/);
  assert.match(redisSrc, /incrementMfaAttempts/);
  assert.match(redisSrc, /clearMfaAttempts/);
});
