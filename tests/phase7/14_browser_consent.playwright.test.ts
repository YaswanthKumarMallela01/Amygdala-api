import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import { chromium } from 'playwright';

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
process.env.APP_BASE_URL = 'http://127.0.0.1:0';
process.env.NODE_ENV = 'test';

test('Phase 7 Browser E2E (Playwright): sign in -> consent screen -> CSRF block -> approve -> PKCE token exchange', async () => {
  const { query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  const { hashPassword } = await import('../../src/services/password.service');
  const { env } = await import('../../src/config/env');
  const { default: app } = await import('../../src/app');

  await runMigrations();

  // Spin up callback receiver + real Amygdala HTTP server
  let capturedCallbackUrl = '';
  const cbServer = http.createServer((req, res) => {
    if (req.url?.startsWith('/callback')) {
      capturedCallbackUrl = `http://127.0.0.1:${(cbServer.address() as any).port}${req.url}`;
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<h1>Agent Authorized</h1>');
  });
  await new Promise<void>((r) => cbServer.listen(0, '127.0.0.1', r));
  const cbPort = (cbServer.address() as any).port;
  const redirectUri = `http://127.0.0.1:${cbPort}/callback`;

  const appServer = http.createServer(app);
  await new Promise<void>((r) => appServer.listen(0, '127.0.0.1', r));
  const appPort = (appServer.address() as any).port;
  const baseUrl = `http://127.0.0.1:${appPort}`;
  (env as any).APP_BASE_URL = baseUrl;

  const email = `pw-consent-${crypto.randomUUID()}@example.com`;
  const password = 'StrongPassword!123';
  const clientId = `pw-agent-${crypto.randomUUID()}`;
  const resource = `http://127.0.0.1:${cbPort}/mcp`;

  const pwHash = await hashPassword(password);
  const uRes = await query(
    'INSERT INTO users (email, name, password_hash, email_verified, client_id) VALUES ($1, $2, $3, true, NULL) RETURNING id',
    [email, 'Browser User', pwHash]
  );
  const userId = uRes.rows[0].id;
  await query(
    `INSERT INTO oauth_clients (client_id, client_name, redirect_uris)
     VALUES ($1, 'Playwright Test Agent', $2)`,
    [clientId, [redirectUri]]
  );

  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const authorizeUrl = `${baseUrl}/oauth/authorize?` + new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    resource,
    scope: 'mcp:tools:list mcp:tools:call',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state: 'pw-state-99',
  }).toString();

  const browser = await chromium.launch({
    headless: true,
    ...(process.platform === 'win32' ? { channel: 'chrome' } : {}),
  });

  try {
    const context = await browser.newContext();
    const page = await context.newPage();

    // 1. Unauthenticated browser visits /oauth/authorize -> MUST show Sign In form
    await page.goto(authorizeUrl, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('input[type="email"]');
    await page.waitForSelector('input[type="password"]');

    // 2. Sign in inside the real browser
    await page.fill('input[type="email"]', email);
    await page.fill('input[type="password"]', password);
    await Promise.all([
      page.waitForURL((u) => u.pathname === '/oauth/authorize'),
      page.click('button[type="submit"]'),
    ]);

    // 3. Verify consent screen displays agent name, resource, scopes, and CSRF hidden field
    const html = await page.content();
    assert.match(html, /Playwright Test Agent/);
    assert.match(html, /mcp:tools:call/);
    const csrfVal = await page.inputValue('input[name="_csrf"]');
    assert.ok(csrfVal && csrfVal.length >= 20, 'Consent form must include a strong _csrf token');

    // 4. Forged CSRF POST from browser MUST be rejected with 403
    const forgedStatus = await page.evaluate(async (params) => {
      const fd = new URLSearchParams({ ...params, _csrf: 'forged-bad-csrf-token', decision: 'approve' });
      const res = await fetch('/oauth/authorize', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: fd });
      return res.status;
    }, {
      client_id: clientId,
      redirect_uri: redirectUri,
      state: 'pw-state-99',
      scope: 'mcp:tools:list mcp:tools:call',
      resource,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });
    assert.equal(forgedStatus, 403, 'Forged CSRF submission must be rejected with 403');

    // 5. Real Approve click redirects browser with code + state + RFC 9207 iss
    await Promise.all([
      page.waitForURL((u) => u.origin === `http://127.0.0.1:${cbPort}`),
      page.click('button.approve'),
    ]);
    assert.ok(capturedCallbackUrl, 'Expected callback redirect to be captured');
    const cbParsed = new URL(capturedCallbackUrl);
    const code = cbParsed.searchParams.get('code');
    assert.ok(code, 'Callback must include authorization code');
    assert.equal(cbParsed.searchParams.get('state'), 'pw-state-99');
    assert.equal(cbParsed.searchParams.get('iss'), baseUrl);

    // 6. Exchange authorization code with PKCE verifier
    const tokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code!,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_verifier: verifier,
        resource,
      }),
    });
    assert.equal(tokRes.status, 200);
    const tokJson = (await tokRes.json()) as any;
    assert.ok(tokJson.access_token);
  } finally {
    await browser.close();
    appServer.close();
    cbServer.close();
    await query('DELETE FROM oauth_clients WHERE client_id = $1', [clientId]).catch(() => {});
    await query('DELETE FROM users WHERE id = $1', [userId]).catch(() => {});
  }
});
