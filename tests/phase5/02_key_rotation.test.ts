import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

const keyOld = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
const keyNew = crypto.generateKeyPairSync('rsa', {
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
process.env.JWT_PRIVATE_KEY = keyNew.privateKey;
process.env.JWT_PUBLIC_KEY = keyNew.publicKey;
process.env.JWT_PREVIOUS_PUBLIC_KEYS = keyOld.publicKey;
process.env.REDIS_URL = 'redis://localhost:6379';
process.env.APP_BASE_URL = 'https://amygdala-api-37nt.onrender.com';

test('Phase 5.2: kid is derived per key (never hardcoded amygdala-key-1) and JWKS publishes old + new keys', async () => {
  const jwtSvc = await import('../../src/services/jwt.service');

  const kidNew = jwtSvc.computeKeyId(keyNew.publicKey);
  const kidOld = jwtSvc.computeKeyId(keyOld.publicKey);
  assert.notEqual(kidNew, 'amygdala-key-1');
  assert.notEqual(kidOld, 'amygdala-key-1');
  assert.notEqual(kidNew, kidOld);

  const jwks = jwtSvc.getJWKS();
  assert.equal(jwks.keys.length, 2, 'JWKS must publish both active and previous key during overlap');
  const kids = jwks.keys.map((k: any) => k.kid);
  assert.ok(kids.includes(kidNew), 'JWKS must include active key kid');
  assert.ok(kids.includes(kidOld), 'JWKS must include previous key kid');

  // Signed access tokens must carry the derived active kid in header
  const tokenNew = jwtSvc.signAccessToken({ sub: 'u1', email: 'a@b.com', aud: 'proj-A' });
  const decNew = jwt.decode(tokenNew, { complete: true }) as any;
  assert.equal(decNew.header.kid, kidNew);

  // Tokens signed by the previous key must still verify during overlap window
  const tokenOld = jwt.sign(
    { sub: 'u1', email: 'a@b.com' },
    keyOld.privateKey,
    {
      algorithm: 'RS256',
      issuer: 'amygdala',
      audience: 'proj-A',
      expiresIn: 300,
      keyid: kidOld,
      header: { alg: 'RS256', typ: 'at+jwt', kid: kidOld },
    }
  );
  const verifiedOld = jwtSvc.verifyAccessToken(tokenOld, { audience: 'proj-A' });
  assert.equal(verifiedOld.sub, 'u1');
});
