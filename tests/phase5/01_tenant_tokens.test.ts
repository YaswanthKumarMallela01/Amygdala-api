import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

// Generate ephemeral RSA keypair strictly in-memory for testing
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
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
process.env.JWT_PRIVATE_KEY = privateKey;
process.env.JWT_PUBLIC_KEY = publicKey;
process.env.REDIS_URL = 'redis://localhost:6379';
process.env.APP_BASE_URL = 'https://amygdala-api-37nt.onrender.com';

test('Phase 5.1: access, MFA, and OTP tokens carry aud, distinct typ headers, and unique jti', async () => {
  const jwtSvc = await import('../../src/services/jwt.service');

  const at1 = jwtSvc.signAccessToken({ sub: 'u1', email: 'a@b.com', aud: 'proj-A' });
  const at2 = jwtSvc.signAccessToken({ sub: 'u1', email: 'a@b.com', aud: 'proj-A' });
  const mfa = jwtSvc.signMfaChallengeToken('u1', 'proj-A');
  const otp = jwtSvc.signOtpChallengeToken({ sub: 'u1', scope: 'login_otp', clientId: 'proj-A', challengeId: 'c1' }, 300);

  const decAt1 = jwt.decode(at1, { complete: true }) as any;
  const decAt2 = jwt.decode(at2, { complete: true }) as any;
  const decMfa = jwt.decode(mfa.mfaToken, { complete: true }) as any;
  const decOtp = jwt.decode(otp.otpToken, { complete: true }) as any;

  assert.equal(decAt1.header.typ, 'at+jwt');
  assert.equal(decMfa.header.typ, 'mfa+jwt');
  assert.equal(decOtp.header.typ, 'otp+jwt');

  assert.equal(decAt1.payload.aud, 'proj-A');
  assert.equal(decMfa.payload.aud, 'proj-A');
  assert.equal(decOtp.payload.aud, 'proj-A');

  assert.ok(decAt1.payload.jti && typeof decAt1.payload.jti === 'string');
  assert.notEqual(decAt1.payload.jti, decAt2.payload.jti, 'Every token must get a unique jti');
  assert.ok(decMfa.payload.jti);
  assert.ok(decOtp.payload.jti);
});

test('Phase 5.1: verifyAccessToken rejects wrong typ header and wrong audience', async () => {
  const jwtSvc = await import('../../src/services/jwt.service');
  const mfa = jwtSvc.signMfaChallengeToken('u1', 'proj-A');
  const otp = jwtSvc.signOtpChallengeToken({ sub: 'u1', scope: 'login_otp', clientId: 'proj-A', challengeId: 'c1' }, 300);
  const accessA = jwtSvc.signAccessToken({ sub: 'u1', email: 'a@b.com', aud: 'proj-A' });

  // MFA and OTP tokens must be rejected by access-token verifier
  assert.throws(() => jwtSvc.verifyAccessToken(mfa.mfaToken, { audience: 'proj-A' }));
  assert.throws(() => jwtSvc.verifyAccessToken(otp.otpToken, { audience: 'proj-A' }));

  // Wrong audience must be rejected
  assert.throws(() => jwtSvc.verifyAccessToken(accessA, { audience: 'proj-B' }));

  // Matching audience and typ succeeds
  const ok = jwtSvc.verifyAccessToken(accessA, { audience: 'proj-A' });
  assert.equal(ok.sub, 'u1');
  assert.equal(ok.aud, 'proj-A');
});

test('Phase 5.1: verifyTokenWithType enforces distinct challenge types', async () => {
  const jwtSvc = await import('../../src/services/jwt.service');
  const mfa = jwtSvc.signMfaChallengeToken('u1', 'proj-A');
  const otp = jwtSvc.signOtpChallengeToken({ sub: 'u1', scope: 'login_otp', clientId: 'proj-A', challengeId: 'c1' }, 300);

  assert.throws(() => jwtSvc.verifyTokenWithType(mfa.mfaToken, 'otp+jwt', { audience: 'proj-A' }));
  assert.throws(() => jwtSvc.verifyTokenWithType(otp.otpToken, 'mfa+jwt', { audience: 'proj-A' }));
  const okMfa = jwtSvc.verifyTokenWithType(mfa.mfaToken, 'mfa+jwt', { audience: 'proj-A' });
  assert.equal(okMfa.sub, 'u1');
  const okOtp = jwtSvc.verifyTokenWithType(otp.otpToken, 'otp+jwt', { audience: 'proj-A' });
  assert.equal(okOtp.sub, 'u1');
});

test('Phase 5.1: authMiddleware checks user tenant membership, aud, and typ', async () => {
  const fs = await import('node:fs');
  const src = fs.readFileSync('src/middleware/auth.ts', 'utf8');
  assert.match(src, /at\+jwt/, 'authMiddleware must check typ header is at+jwt');
  assert.match(src, /expectedAudience/, 'authMiddleware must verify aud against calling project/console');
  assert.match(src, /userRow\.client_id.*!==.*expectedClientId|TENANT_MISMATCH/, 'authMiddleware must verify user belongs to calling project');
});
