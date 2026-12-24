import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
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

test('Phase 1: exact-origin matcher rejects substring bypasses, wildcards for redirects, and prod localhost', async () => {
  const { isExactOriginAllowed, isRedirectOriginAllowed } = await import('../../src/utils/origins');

  // Exact match allowed
  assert.equal(isExactOriginAllowed('https://dogear.pages.dev', ['https://dogear.pages.dev'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: false }), true);
  assert.equal(isExactOriginAllowed('https://amygdala.test', [], { appOrigin: 'https://amygdala.test', allowDevLocalhost: false }), true);

  // Substring / lookalike bypasses MUST be rejected
  assert.equal(isExactOriginAllowed('https://evil-localhost.com', ['https://dogear.pages.dev'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: true }), false);
  assert.equal(isExactOriginAllowed('https://evil-127.0.0.1.attacker.io', ['https://dogear.pages.dev'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: true }), false);
  assert.equal(isExactOriginAllowed('https://evil.onrender.com', ['https://dogear.pages.dev'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: false }), false);
  assert.equal(isExactOriginAllowed('https://dogear.pages.dev.evil.com', ['https://dogear.pages.dev'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: false }), false);
  assert.equal(isExactOriginAllowed('https://evil.com', ['https://dogear.pages.dev'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: false }), false);

  // Localhost rejected when allowDevLocalhost is false (production)
  assert.equal(isExactOriginAllowed('http://localhost:3000', ['https://dogear.pages.dev'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: false }), false);
  assert.equal(isExactOriginAllowed('http://127.0.0.1:5173', ['https://dogear.pages.dev'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: false }), false);
  // Allowed only in dev
  assert.equal(isExactOriginAllowed('http://localhost:3000', ['https://dogear.pages.dev'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: true }), true);

  // Wildcard '*' MUST NOT allow arbitrary redirect_uri targets
  assert.equal(isRedirectOriginAllowed('https://attacker.evil/steal', ['*'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: false }), false);
  assert.equal(isRedirectOriginAllowed('https://dogear.pages.dev/callback', ['https://dogear.pages.dev'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: false }), true);
  assert.equal(isRedirectOriginAllowed('javascript:alert(1)', ['*'], { appOrigin: 'https://amygdala.test', allowDevLocalhost: false }), false);
});

test('Phase 1: /console/auth rejects cross-origin, lookalike, and Referer-spoofed requests in production', async () => {
  const prevEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    const { consoleAuthMiddleware } = await import('../../src/middleware/api-key');

    const callMw = (headers: Record<string, string>, method = 'POST') =>
      new Promise<{ status: number; body: any; headers: Record<string, string>; nextCalled: boolean }>((resolve) => {
        const resHeaders: Record<string, string> = {};
        let status = 200;
        let body: any = null;
        let nextCalled = false;
        const req: any = {
          method,
          path: '/login',
          header: (k: string) => headers[k.toLowerCase()],
          query: {},
        };
        const res: any = {
          setHeader: (k: string, v: string) => { resHeaders[k.toLowerCase()] = v; },
          status: (s: number) => { status = s; return res; },
          json: (b: any) => { body = b; resolve({ status, body, headers: resHeaders, nextCalled }); return res; },
          end: () => { resolve({ status, body, headers: resHeaders, nextCalled }); return res; },
        };
        consoleAuthMiddleware(req, res, () => {
          nextCalled = true;
          resolve({ status, body, headers: resHeaders, nextCalled });
        });
      });

    // Disallowed evil origin -> 403
    const evil = await callMw({ origin: 'https://evil-onrender.com' });
    assert.equal(evil.status, 403);
    assert.equal(evil.nextCalled, false);

    // Localhost blocked on /console/auth in production -> 403
    const localProd = await callMw({ origin: 'http://localhost:3000' });
    assert.equal(localProd.status, 403);
    assert.equal(localProd.nextCalled, false);

    // Disallowed Referer on state-changing POST without Origin -> 403
    const badReferer = await callMw({ referer: 'https://evil.example.com/attack.html' }, 'POST');
    assert.equal(badReferer.status, 403);
    assert.equal(badReferer.nextCalled, false);

    // Exact APP_BASE_URL origin allowed
    const ok = await callMw({ origin: 'https://amygdala.test' }, 'POST');
    assert.equal(ok.nextCalled, true);
    assert.equal(ok.headers['access-control-allow-origin'], 'https://amygdala.test');

    // OPTIONS preflight for evil origin must NOT echo Allow-Origin
    const preflightEvil = await callMw({ origin: 'https://evil.example.com' }, 'OPTIONS');
    assert.equal(preflightEvil.headers['access-control-allow-origin'], undefined);
  } finally {
    process.env.NODE_ENV = prevEnv;
  }
});

test('Phase 1: apiKeyMiddleware never echoes Access-Control-Allow-Credentials with wildcard or substring origin', async () => {
  const { apiKeyMiddleware } = await import('../../src/middleware/api-key');

  const resHeaders: Record<string, string> = {};
  let ended = false;
  const req: any = {
    method: 'OPTIONS',
    path: '/login',
    header: (k: string) => (k.toLowerCase() === 'origin' ? 'https://evil.example.com' : undefined),
    query: {},
  };
  const res: any = {
    setHeader: (k: string, v: string) => { resHeaders[k.toLowerCase()] = v; },
    status: () => res,
    end: () => { ended = true; return res; },
  };
  await apiKeyMiddleware(req, res, () => {});
  assert.equal(ended, true);
  // Must NOT reflect arbitrary Origin with credentials on OPTIONS
  assert.equal(
    resHeaders['access-control-allow-origin'] === 'https://evil.example.com' &&
    resHeaders['access-control-allow-credentials'] === 'true',
    false,
    'OPTIONS preflight must not blindly echo arbitrary Origin with Allow-Credentials: true'
  );
});
