import express from 'express';
import helmet from 'helmet';
import pinoHttp from 'pino-http';
import path from 'path';
import fs from 'fs';
import { logger } from './utils/logger';
import { apiKeyMiddleware, consoleAuthMiddleware } from './middleware/api-key';
import { createRateLimiter } from './middleware/rate-limit';
import { requestIdMiddleware } from './middleware/request-id';
import { query } from './db/client';
import { redis } from './services/redis.service';
import { hashToken } from './utils/crypto';
import { getProjectCustomFields } from './services/custom-fields.service';
import { getJWKS } from './services/jwt.service';
import { buildAuthorizationServerMetadata } from './services/oauth21.service';
import authRouter from './routes/v1/auth';
import oauthRouter from './routes/oauth';

import { env } from './config/env';

const app = express();
app.set('trust proxy', 1);

const connectOrigins = ["'self'", 'https://challenges.cloudflare.com', 'https://amygdala-api-37nt.onrender.com'];
try {
  const appOrigin = new URL(env.APP_BASE_URL).origin;
  if (!connectOrigins.includes(appOrigin)) connectOrigins.push(appOrigin);
} catch {}

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", 'https://challenges.cloudflare.com'],
      scriptSrcAttr: ["'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
      imgSrc: ["'self'", 'data:', 'https:'],
      connectSrc: connectOrigins,
      frameSrc: ["'self'", 'https://challenges.cloudflare.com'],
      frameAncestors: ["'none'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      upgradeInsecureRequests: process.env.NODE_ENV === 'production' ? [] : null
    }
  },
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  },
  frameguard: { action: 'deny' },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' }
}));
app.use(express.json());
app.use(requestIdMiddleware);
app.use(pinoHttp({
  logger,
  genReqId(req) {
    return (req as any).requestId || (req as any).id;
  },
  redact: ['req.headers.authorization', 'req.headers["x-api-key"]', 'req.headers.cookie'],
  serializers: {
    req(req) {
      const safeUrl = typeof req.url === 'string'
        ? req.url.replace(/([?&](?:api_key|x-api-key|apiKey|token|turnstile_token)=)[^&]*/gi, '$1[REDACTED]')
        : req.url;
      return {
        id: req.id,
        method: req.method,
        url: safeUrl,
        remoteAddress: req.remoteAddress,
      };
    },
  },
}));
app.use(createRateLimiter());

// Prevent browser/proxy caching of sensitive auth, OTP, and session responses
const noStoreAuthHeaders: express.RequestHandler = (_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  next();
};

// API key middleware for all external /v1/auth routes
app.use('/v1/auth', noStoreAuthHeaders, apiKeyMiddleware, authRouter);

// Keyless same-origin middleware for the built-in developer console (resolves MASTER_API_KEY server-side if configured)
app.use('/console/auth', noStoreAuthHeaders, consoleAuthMiddleware, authRouter);

// Health check (liveness — no API key required)
app.get('/health', (_req, res) => res.json({ status: 'ok' }));

// RFC 8414 OAuth 2.1 Authorization Server Metadata & root JWKS for MCP clients
app.get('/.well-known/oauth-authorization-server', (_req, res) => {
  res.json(buildAuthorizationServerMetadata(env.APP_BASE_URL));
});
app.get('/.well-known/jwks.json', (_req, res) => {
  res.json(getJWKS());
});
app.use('/oauth', noStoreAuthHeaders, oauthRouter);

// Readiness check (verifies Postgres and Redis connectivity with short timeout)
app.get('/ready', async (_req, res) => {
  const withTimeout = <T,>(promise: Promise<T>, ms: number = 2000): Promise<T> =>
    Promise.race([
      promise,
      new Promise<T>((_, reject) => setTimeout(() => reject(new Error('timeout')), ms)),
    ]);

  let dbOk = false;
  let redisOk = false;
  try {
    await withTimeout(query('SELECT 1'));
    dbOk = true;
  } catch (err) {
    logger.warn({ err }, 'Readiness check failed for Postgres');
  }
  try {
    const pong = await withTimeout(redis.ping());
    redisOk = pong === 'PONG';
  } catch (err) {
    logger.warn({ err }, 'Readiness check failed for Redis');
  }

  const ready = dbOk && redisOk;
  return res.status(ready ? 200 : 503).json({
    status: ready ? 'ready' : 'degraded',
    checks: { postgres: dbOk ? 'ok' : 'error', redis: redisOk ? 'ok' : 'error' },
  });
});

// Public config for frontend (Turnstile sitekey, hosted verification helper, and per-project policy flags)
app.get('/config', async (req, res) => {
  const baseUrl = env.APP_BASE_URL.replace(/\/$/, '');
  const apiKey = String(
    req.header('x-api-key') ||
    req.query['x-api-key'] ||
    req.query.apiKey ||
    req.query.api_key ||
    ''
  ).trim();

  // Safe defaults (console policy when no project API key is supplied)
  let projectName: string | undefined;
  let signupOtpEnabled = true;
  let loginOtpEnabled = false;
  let mfaEnabled = true;
  let customFields: any[] = [];

  if (apiKey) {
    try {
      const hash = hashToken(apiKey);
      const clientRes = await query(
        'SELECT name, COALESCE(require_login_otp, false) AS require_login_otp, COALESCE(require_signup_otp, false) AS require_signup_otp, COALESCE(require_mfa, true) AS require_mfa, custom_fields FROM api_clients WHERE api_key_hash = $1 LIMIT 1',
        [hash]
      ).catch(async (err: any) => {
        if (err?.code === '42703') {
          return await query('SELECT name FROM api_clients WHERE api_key_hash = $1 LIMIT 1', [hash]);
        }
        throw err;
      });
      if (clientRes.rows.length > 0) {
        const c = clientRes.rows[0];
        projectName = c.name || undefined;
        loginOtpEnabled = !!c.require_login_otp;
        signupOtpEnabled = !!c.require_signup_otp;
        mfaEnabled = c.require_mfa !== false;
        customFields = getProjectCustomFields(c.custom_fields);
      }
    } catch (err) {
      logger.warn({ err }, 'Could not resolve project flags for GET /config');
    }
  }

  res.json({
    turnstileSiteKey: env.TURNSTILE_SITE_KEY,
    hostedTurnstileUrl: `${baseUrl}/verify-bot`,
    hostedTurnstileScript: `${baseUrl}/amygdala-turnstile.js`,
    appName: 'Amygdala',
    ...(projectName ? { projectName } : {}),
    emailOtpEnabled: signupOtpEnabled || loginOtpEnabled,
    signupOtpEnabled,
    loginOtpEnabled,
    mfaEnabled,
    turnstileRequiredOnSignup: true,
    turnstileRequiredOnLogin: true,
    customFields,
  });
});

// Favicon handler (supports PNG and multi-size ICO with caching)
app.get('/favicon.ico', (_req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=86400');
  const ico = path.join(process.cwd(), 'favicon.ico');
  if (fs.existsSync(ico)) return res.type('image/x-icon').sendFile(ico);
  const altIco = path.join(__dirname, '../favicon.ico');
  if (fs.existsSync(altIco)) return res.type('image/x-icon').sendFile(altIco);
  const p = path.join(process.cwd(), 'fevicon.png');
  if (fs.existsSync(p)) return res.type('image/png').sendFile(p);
  res.status(204).end();
});

app.get(['/fevicon.png', '/favicon.png'], (_req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=86400');
  const p = path.join(process.cwd(), 'fevicon.png');
  if (fs.existsSync(p)) return res.type('image/png').sendFile(p);
  const alt = path.join(__dirname, '../fevicon.png');
  if (fs.existsSync(alt)) return res.type('image/png').sendFile(alt);
  res.status(204).end();
});

function injectTurnstileSiteKey(html: string): string {
  if (!env.TURNSTILE_SITE_KEY) return html;
  const safeKey = env.TURNSTILE_SITE_KEY.replace(/"/g, '&quot;');
  return html
    .replace(/data-sitekey="[^"]*"/g, `data-sitekey="${safeKey}"`)
    .replace(
      /<meta name="amygdala-turnstile-sitekey" content="[^"]*">/,
      `<meta name="amygdala-turnstile-sitekey" content="${safeKey}">`
    );
}

// Helper to serve test dashboard with dynamic config injection
function serveTestDashboard(_req: express.Request, res: express.Response) {
  let filePath = path.join(__dirname, '../test-client.html');
  if (!fs.existsSync(filePath)) {
    filePath = path.join(process.cwd(), 'test-client.html');
  }
  if (!fs.existsSync(filePath)) {
    return res.status(404).send('test-client.html not found');
  }

  const html = injectTurnstileSiteKey(fs.readFileSync(filePath, 'utf8'));
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(html);
}

// Helper to serve standalone tenant test client app (index.html)
function serveClientApp(_req: express.Request, res: express.Response) {
  let filePath = path.join(__dirname, '../index.html');
  if (!fs.existsSync(filePath)) {
    filePath = path.join(process.cwd(), 'index.html');
  }
  if (!fs.existsSync(filePath)) {
    return res.status(404).send('index.html not found');
  }
  const html = injectTurnstileSiteKey(fs.readFileSync(filePath, 'utf8'));
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(html);
}

// Serve Test Authentication Dashboard at root and /test
app.get('/', serveTestDashboard);
app.get('/test', serveTestDashboard);
app.get('/dashboard', serveTestDashboard);

// Serve Client Tenant Demo at /client, /demo, /sample-client, and /index.html
app.get('/client', serveClientApp);
app.get('/demo', serveClientApp);
app.get('/sample-client', serveClientApp);
app.get('/index.html', serveClientApp);

// Helper to check if an origin is allowed for a given api_clients row
function isOriginAllowedForClient(origin: string, allowedOrigins: string[] = []): boolean {
  if (!origin) return false;
  let parsed: URL;
  try {
    parsed = new URL(origin);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  } catch {
    return false;
  }
  const normalizedTarget = parsed.origin.toLowerCase();
  const normalizedAllowed = allowedOrigins.map((entry) => {
    const trimmed = String(entry || '').trim();
    if (trimmed === '*') return '*';
    try {
      return new URL(trimmed).origin.toLowerCase();
    } catch {
      return trimmed.replace(/\/$/, '').toLowerCase();
    }
  });
  if (normalizedAllowed.includes('*') || normalizedAllowed.includes(normalizedTarget)) return true;
  try {
    const appOrigin = new URL(env.APP_BASE_URL).origin.toLowerCase();
    if (
      normalizedTarget === appOrigin ||
      parsed.hostname === 'localhost' ||
      parsed.hostname === '127.0.0.1' ||
      parsed.hostname.endsWith('.onrender.com')
    ) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

// Drop-in cross-origin helper script for zero-config hosted Cloudflare Turnstile on ANY website
app.get('/amygdala-turnstile.js', (_req, res) => {
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.send(`(function(global){
  'use strict';
  var scriptEl = document.currentScript;
  var defaultBase = (scriptEl && scriptEl.src) ? new URL(scriptEl.src).origin : '${env.APP_BASE_URL.replace(/\/$/, '')}';

  function verify(opts) {
    opts = opts || {};
    var apiKey = String(opts.apiKey || '').trim();
    var baseUrl = String(opts.baseUrl || defaultBase).replace(/\\/$/, '');
    var mode = opts.mode || 'popup';
    var timeoutMs = Number(opts.timeoutMs || 180000);

    if (!apiKey) {
      return Promise.reject(new Error('AmygdalaTurnstile.verify requires { apiKey }'));
    }

    var targetOrigin = window.location.origin;
    if (mode === 'redirect') {
      var returnUrl = opts.redirectUri || (window.location.origin + window.location.pathname);
      window.location.href = baseUrl + '/verify-bot?api_key=' + encodeURIComponent(apiKey) + '&redirect_uri=' + encodeURIComponent(returnUrl);
      return new Promise(function(){});
    }

    var expectedOrigin = new URL(baseUrl).origin;
    var url = baseUrl + '/verify-bot?api_key=' + encodeURIComponent(apiKey) + '&origin=' + encodeURIComponent(targetOrigin);
    var w = 440, h = 420;
    var left = Math.max(0, Math.round((window.screenX || 0) + (window.outerWidth - w) / 2));
    var top = Math.max(0, Math.round((window.screenY || 0) + (window.outerHeight - h) / 2));
    var popup = window.open(url, 'amygdala_turnstile_verify', 'width=' + w + ',height=' + h + ',left=' + left + ',top=' + top + ',menubar=no,toolbar=no,status=no');

    if (!popup) {
      return Promise.reject(new Error('Popup blocked. Allow popups or call AmygdalaTurnstile.verify({ apiKey, mode: "redirect" }).'));
    }

    return new Promise(function(resolve, reject) {
      var settled = false;
      function cleanup() {
        window.removeEventListener('message', onMessage);
        clearInterval(closeTimer);
        clearTimeout(timeoutTimer);
      }
      function onMessage(ev) {
        if (ev.origin !== expectedOrigin || !ev.data || ev.data.type !== 'amygdala:turnstile') return;
        if (settled) return;
        settled = true;
        cleanup();
        try { popup.close(); } catch (e) {}
        if (ev.data.token) resolve(ev.data.token);
        else reject(new Error(ev.data.error || 'Verification cancelled or failed'));
      }
      var closeTimer = setInterval(function() {
        if (popup.closed && !settled) {
          settled = true;
          cleanup();
          reject(new Error('Verification window closed before completing challenge.'));
        }
      }, 400);
      var timeoutTimer = setTimeout(function() {
        if (!settled) {
          settled = true;
          cleanup();
          try { popup.close(); } catch (e) {}
          reject(new Error('Verification timed out.'));
        }
      }, timeoutMs);
      window.addEventListener('message', onMessage);
    });
  }

  function consumeRedirectToken() {
    var hash = window.location.hash ? window.location.hash.substring(1) : '';
    if (!hash) return null;
    var params = new URLSearchParams(hash);
    var token = params.get('turnstile_token');
    if (!token) return null;
    params.delete('turnstile_token');
    var rest = params.toString();
    history.replaceState(null, '', window.location.pathname + window.location.search + (rest ? '#' + rest : ''));
    return token;
  }

  function consumeRedirectError() {
    var hash = window.location.hash ? window.location.hash.substring(1) : '';
    if (!hash) return null;
    var params = new URLSearchParams(hash);
    var err = params.get('auth_error');
    if (!err) return null;
    params.delete('auth_error');
    var rest = params.toString();
    history.replaceState(null, '', window.location.pathname + window.location.search + (rest ? '#' + rest : ''));
    return err;
  }

  global.AmygdalaTurnstile = {
    verify: verify,
    consumeRedirectToken: consumeRedirectToken,
    consumeRedirectError: consumeRedirectError
  };
})(window);`);
});

// Hosted Turnstile verification page — runs on Amygdala's own Cloudflare-verified domain
// so any client website using a valid API key gets real Turnstile without per-domain Cloudflare config.
app.get('/verify-bot', async (req, res) => {
  res.setHeader('Cross-Origin-Opener-Policy', 'unsafe-none');
  res.setHeader('Content-Type', 'text/html; charset=utf-8');

  const apiKey = String(req.query.api_key || req.query['x-api-key'] || req.query.apiKey || '').trim();
  const originParam = String(req.query.origin || '').trim();
  const redirectUriParam = String(req.query.redirect_uri || '').trim();

  const renderError = (statusCode: number, message: string) => {
    const safeMsg = message.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    return res.status(statusCode).send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Amygdala Verification</title>
<link rel="icon" type="image/png" href="/fevicon.png?v=4">
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#090b0d;color:#e4eeea;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;padding:24px;}
  .card{max-width:390px;width:100%;background:#121519;border:1px solid rgba(255,255,255,.09);border-radius:14px;padding:28px;text-align:center;}
  h1{font-size:19px;margin:0 0 8px;color:#e4eeea;}
  p{font-size:13.5px;color:#98a2a0;line-height:1.5;margin:0;}
</style></head>
<body><div class="card"><h1>Verification Unavailable</h1><p>${safeMsg}</p></div></body></html>`);
  };

  if (!apiKey) {
    return renderError(400, 'Missing api_key parameter. Pass your project API key when opening /verify-bot.');
  }

  let client: any;
  try {
    const hash = hashToken(apiKey);
    const result = await query('SELECT id, name, allowed_origins FROM api_clients WHERE api_key_hash = $1', [hash]);
    if (result.rows.length === 0) {
      return renderError(401, 'Invalid API key. Check your project credentials and try again.');
    }
    client = result.rows[0];
  } catch (err) {
    logger.error({ err }, 'Hosted Turnstile verification DB error');
    return renderError(503, 'Authentication database is temporarily unavailable.');
  }

  let targetOrigin = '';
  let validatedRedirect = '';
  if (redirectUriParam) {
    try {
      const parsed = new URL(redirectUriParam);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return renderError(400, 'Invalid redirect_uri protocol. Only http and https are allowed.');
      }
      if (!isOriginAllowedForClient(parsed.origin, client.allowed_origins || [])) {
        return renderError(403, `Redirect origin '${parsed.origin}' is not allowed for this API key.`);
      }
      validatedRedirect = redirectUriParam;
      targetOrigin = parsed.origin;
    } catch {
      return renderError(400, 'Invalid redirect_uri parameter.');
    }
  } else if (originParam) {
    if (!isOriginAllowedForClient(originParam, client.allowed_origins || [])) {
      return renderError(403, `Origin '${originParam}' is not allowed for this API key.`);
    }
    targetOrigin = new URL(originParam).origin;
  } else {
    return renderError(400, 'Provide either origin (for popup mode) or redirect_uri (for redirect mode).');
  }

  logger.info(
    {
      clientId: client.id,
      mode: validatedRedirect ? 'redirect' : 'popup',
      targetOrigin,
      hasSiteKey: !!env.TURNSTILE_SITE_KEY,
    },
    'Hosted Turnstile page served'
  );

  const safeSiteKey = JSON.stringify(env.TURNSTILE_SITE_KEY || '');
  const safeTargetOrigin = JSON.stringify(targetOrigin);
  const safeRedirect = JSON.stringify(validatedRedirect);
  const safeAppName = String(client.name || 'Application').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

  return res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Verify Human — Amygdala</title>
  <link rel="icon" type="image/png" href="/fevicon.png?v=4">
  <script src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=renderHostedTurnstile" async defer></script>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      background: radial-gradient(ellipse 60% 40% at 50% 0%, rgba(62, 142, 126, 0.12), transparent 65%), #090b0d;
      color: #e4eeea;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    }
    .card {
      width: 100%;
      max-width: 380px;
      background: #121519;
      border: 1px solid rgba(255, 255, 255, 0.09);
      border-radius: 16px;
      padding: 30px 24px;
      text-align: center;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
    }
    .logo {
      width: 48px;
      height: 48px;
      border-radius: 12px;
      margin: 0 auto 14px;
      display: block;
    }
    h1 { font-size: 19px; font-weight: 700; color: #e4eeea; margin-bottom: 6px; letter-spacing: -0.01em; }
    p { font-size: 13px; color: #98a2a0; line-height: 1.5; margin-bottom: 20px; }
    .app-pill {
      display: inline-block;
      background: #123b36;
      border: 1px solid rgba(62, 142, 126, 0.45);
      color: #a9cdb8;
      padding: 2px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      margin-bottom: 18px;
    }
    .widget-wrap {
      display: flex;
      justify-content: center;
      min-height: 68px;
      align-items: center;
    }
    .status {
      margin-top: 14px;
      font-size: 12.5px;
      color: #a9cdb8;
      min-height: 18px;
      line-height: 1.45;
    }
    .status.ok { color: #e4eeea; }
    .status.err { color: #f0b8a8; }
    .actions {
      display: none;
      gap: 8px;
      justify-content: center;
      margin-top: 14px;
      flex-wrap: wrap;
    }
    .actions.show { display: flex; }
    .btn {
      appearance: none;
      border-radius: 8px;
      padding: 8px 14px;
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
      border: 1px solid rgba(255, 255, 255, 0.14);
      background: #1a2024;
      color: #e4eeea;
    }
    .btn.primary {
      background: #123b36;
      border-color: rgba(62, 142, 126, 0.55);
      color: #e4eeea;
    }
  </style>
</head>
<body>
  <div class="card">
    <img src="/fevicon.png?v=4" alt="Amygdala" class="logo">
    <h1>Security Check</h1>
    <div class="app-pill">${safeAppName}</div>
    <p>Complete this quick human verification to continue securely. No domain setup required.</p>
    <div class="widget-wrap"><div id="tsWidget"></div></div>
    <div class="status" id="statusMsg">Waiting for verification...</div>
    <div class="actions" id="actionBtns">
      <button type="button" class="btn primary" id="retryBtn">Retry</button>
      <a class="btn" id="returnBtn" href="#">Return to app</a>
    </div>
  </div>
  <script>
    var SITE_KEY = ${safeSiteKey};
    var TARGET_ORIGIN = ${safeTargetOrigin};
    var REDIRECT_URI = ${safeRedirect};
    var settled = false;
    var rendered = false;
    var FATAL_CODES = {
      '110100': 'Turnstile site key is invalid on this server.',
      '110110': 'Turnstile site key is not found or disabled.',
      '110200': 'This verification host is not authorized in Cloudflare Turnstile.',
      '400020': 'Turnstile site key is invalid.',
      '400070': 'Turnstile site key is disabled.'
    };

    function buildRedirectUrl(paramName, value) {
      try {
        var u = new URL(REDIRECT_URI);
        var params = new URLSearchParams(u.hash ? u.hash.substring(1) : '');
        params.delete('turnstile_token');
        params.delete('auth_error');
        params.set(paramName, value);
        u.hash = params.toString();
        return u.toString();
      } catch (e) {
        var base = REDIRECT_URI.split('#')[0];
        return base + '#' + paramName + '=' + encodeURIComponent(value);
      }
    }

    function showActions(errorMsg) {
      var wrap = document.getElementById('actionBtns');
      var retryBtn = document.getElementById('retryBtn');
      var returnBtn = document.getElementById('returnBtn');
      if (!wrap) return;
      wrap.className = 'actions show';
      retryBtn.onclick = function() { window.location.reload(); };
      if (REDIRECT_URI) {
        returnBtn.style.display = 'inline-block';
        returnBtn.href = buildRedirectUrl('auth_error', errorMsg);
      } else {
        returnBtn.style.display = 'none';
      }
    }

    function finish(token) {
      if (settled) return;
      if (!token) {
        fail('Verification did not return a token. Please try again.', 'missing-token', true);
        return;
      }
      settled = true;
      clearTimeout(loadWatchdog);
      var st = document.getElementById('statusMsg');
      st.className = 'status ok';
      st.textContent = 'Verified! Returning you...';
      // NOTE: Do NOT call siteverify here — Turnstile tokens are single-use and are verified
      // exactly once when the client calls /v1/auth/signup or /v1/auth/login.
      if (REDIRECT_URI) {
        window.location.href = buildRedirectUrl('turnstile_token', token);
        return;
      }
      if (window.opener) {
        window.opener.postMessage({ type: 'amygdala:turnstile', token: token }, TARGET_ORIGIN);
        setTimeout(function() { window.close(); }, 350);
      } else {
        st.textContent = 'Verified! You may close this window.';
      }
    }

    function fail(message, code, shouldAutoReturn) {
      var st = document.getElementById('statusMsg');
      st.className = 'status err';
      st.textContent = message;
      showActions(message);
      if (shouldAutoReturn && !settled) {
        settled = true;
        if (REDIRECT_URI) {
          setTimeout(function() {
            window.location.href = buildRedirectUrl('auth_error', message);
          }, 1200);
        } else if (window.opener) {
          window.opener.postMessage({ type: 'amygdala:turnstile', error: message, code: code || 'turnstile-error' }, TARGET_ORIGIN);
        }
      }
    }

    var loadWatchdog = setTimeout(function() {
      if (!rendered && !settled) {
        fail('Unable to load Cloudflare security challenge. Please check your connection or ad blocker.', 'script-load-error', true);
      }
    }, 15000);

    function renderHostedTurnstile() {
      var el = document.getElementById('tsWidget');
      if (!SITE_KEY) {
        clearTimeout(loadWatchdog);
        fail('Turnstile site key is not configured on this server.', 'missing-site-key', true);
        return;
      }
      if (!window.turnstile || typeof window.turnstile.render !== 'function') {
        setTimeout(renderHostedTurnstile, 200);
        return;
      }
      if (rendered) return;
      rendered = true;
      clearTimeout(loadWatchdog);
      window.turnstile.render(el, {
        sitekey: SITE_KEY,
        theme: 'dark',
        callback: finish,
        'error-callback': function(errorCode) {
          var codeStr = errorCode ? String(errorCode) : '';
          var fatalMsg = FATAL_CODES[codeStr];
          if (fatalMsg) {
            fail(fatalMsg + ' (' + codeStr + ')', codeStr, true);
          } else {
            var detail = codeStr ? ' (code ' + codeStr + ')' : '';
            fail('Turnstile challenge failed' + detail + '. Please retry.', codeStr || 'challenge-error', false);
          }
          return true;
        },
        'expired-callback': function() {
          if (settled) return;
          var st = document.getElementById('statusMsg');
          st.className = 'status';
          st.textContent = 'Verification expired. Please verify again.';
        }
      });
    }
  </script>
</body>
</html>`);
});

// Hosted password reset page linked from reset emails
app.get('/reset-password', (_req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Reset Password — Amygdala</title>
  <link rel="icon" type="image/png" href="/fevicon.png?v=4">
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      background: radial-gradient(ellipse 60% 40% at 50% 0%, rgba(62, 142, 126, 0.12), transparent 65%), #090b0d;
      color: #e4eeea;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    }
    .card {
      width: 100%;
      max-width: 400px;
      background: #121519;
      border: 1px solid rgba(255, 255, 255, 0.09);
      border-radius: 16px;
      padding: 30px 26px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
    }
    .logo { width: 44px; height: 44px; border-radius: 10px; display: block; margin-bottom: 14px; }
    h1 { font-size: 20px; font-weight: 700; margin-bottom: 6px; color: #e4eeea; }
    p.sub { font-size: 13px; color: #98a2a0; line-height: 1.5; margin-bottom: 20px; }
    label { display: block; font-size: 12px; font-weight: 600; color: #a9cdb8; margin-bottom: 6px; }
    input {
      width: 100%;
      background: #090b0d;
      border: 1px solid rgba(255, 255, 255, 0.12);
      border-radius: 10px;
      padding: 11px 12px;
      color: #e4eeea;
      font-size: 14px;
      margin-bottom: 14px;
    }
    input:focus { outline: none; border-color: #3e8e7e; }
    button {
      width: 100%;
      background: #2f7a6b;
      color: #f4f9f7;
      border: 1px solid rgba(228, 238, 234, 0.22);
      border-radius: 10px;
      padding: 12px;
      font-size: 14px;
      font-weight: 700;
      cursor: pointer;
    }
    button:hover { background: #3e8e7e; }
    button:disabled { opacity: 0.6; cursor: not-allowed; }
    .msg { margin-top: 14px; font-size: 13px; line-height: 1.45; min-height: 18px; }
    .msg.ok { color: #a9cdb8; }
    .msg.err { color: #f0b8a8; }
    .pw-wrap { position: relative; margin-bottom: 14px; }
    .pw-wrap input { margin-bottom: 0; padding-right: 40px; }
    .pw-toggle { position: absolute; right: 10px; top: 50%; transform: translateY(-50%); background: transparent; border: none; color: #98a2a0; cursor: pointer; width: auto; padding: 4px; display: inline-flex; align-items: center; }
    .pw-toggle:hover { color: #e4eeea; background: transparent; }
  </style>
</head>
<body>
  <div class="card">
    <img src="/fevicon.png?v=4" alt="Amygdala" class="logo">
    <h1>Reset Password</h1>
    <p class="sub">Enter your reset token (if not pre-filled) and choose a new password of at least 8 characters.</p>
    <form id="resetForm">
      <label for="tokenInput">Reset Token</label>
      <input id="tokenInput" type="text" placeholder="Paste single-use reset token" required>
      <label for="pwInput">New Password</label>
      <div class="pw-wrap">
        <input id="pwInput" type="password" placeholder="At least 8 characters" minlength="8" required>
        <button type="button" class="pw-toggle" onclick="toggleResetPw('pwInput', this)" aria-label="Show password"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>
      </div>
      <label for="pwConfirm">Confirm Password</label>
      <div class="pw-wrap">
        <input id="pwConfirm" type="password" placeholder="Re-enter new password" minlength="8" required>
        <button type="button" class="pw-toggle" onclick="toggleResetPw('pwConfirm', this)" aria-label="Show password"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>
      </div>
      <button id="submitBtn" type="submit">Update Password</button>
    </form>
    <div id="statusMsg" class="msg"></div>
  </div>
  <script>
    document.addEventListener('contextmenu', function(e) { e.preventDefault(); });
    document.addEventListener('keydown', function(e) {
      var k = (e.key || '').toUpperCase();
      if (k === 'F12' || (e.ctrlKey && e.shiftKey && (k === 'I' || k === 'J' || k === 'C')) || (e.ctrlKey && k === 'U')) {
        e.preventDefault();
      }
    });
    function toggleResetPw(id, btn) {
      var el = document.getElementById(id);
      if (!el) return;
      var show = el.type === 'password';
      el.type = show ? 'text' : 'password';
      if (btn) btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    }
    var params = new URLSearchParams(window.location.search);
    var tokenInput = document.getElementById('tokenInput');
    var initialToken = params.get('token') || '';
    if (initialToken) tokenInput.value = initialToken;

    document.getElementById('resetForm').addEventListener('submit', async function(e) {
      e.preventDefault();
      var st = document.getElementById('statusMsg');
      var btn = document.getElementById('submitBtn');
      var token = tokenInput.value.trim();
      var pw = document.getElementById('pwInput').value;
      var confirmPw = document.getElementById('pwConfirm').value;

      if (pw !== confirmPw) {
        st.className = 'msg err';
        st.textContent = 'Passwords do not match.';
        return;
      }

      btn.disabled = true;
      st.className = 'msg';
      st.textContent = 'Updating password...';

      try {
        var res = await fetch('/console/auth/reset-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: token, newPassword: pw })
        });
        var data = await res.json();
        if (!res.ok) {
          st.className = 'msg err';
          st.textContent = data.error || 'Could not reset password.';
        } else {
          st.className = 'msg ok';
          st.textContent = 'Password updated successfully. You can now sign in with your new password.';
          document.getElementById('resetForm').reset();
        }
      } catch (err) {
        st.className = 'msg err';
        st.textContent = 'Network error. Please try again.';
      } finally {
        btn.disabled = false;
      }
    });
  </script>
</body>
</html>`);
});

// Auth callback landing page for OAuth redirects
app.get('/auth/callback', (_req, res) => {
  res.setHeader('Content-Type', 'text/html');
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Amygdala - Authenticating...</title>
  <link rel="icon" type="image/png" href="/fevicon.png?v=4">
  <link rel="icon" type="image/x-icon" href="/favicon.ico?v=4">
  <link rel="apple-touch-icon" href="/fevicon.png?v=4">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #090b0d;
      --card-bg: #121519;
      --card-border: rgba(255, 255, 255, 0.09);
      --text: #e4eeea;
      --text-muted: #98a2a0;
      --accent: #2f7a6b;
      --accent-dark: #f4f9f7;
      --success: #a9cdb8;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      overflow: hidden;
      position: relative;
    }
    .glow-bg {
      position: absolute;
      width: 600px;
      height: 600px;
      background: radial-gradient(circle, rgba(62, 142, 126, 0.24) 0%, rgba(18, 59, 54, 0.14) 45%, transparent 72%);
      top: 50%;
      left: 50%;
      transform: translate(-50%, -50%);
      pointer-events: none;
      z-index: 0;
    }
    .card {
      position: relative;
      z-index: 10;
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 18px;
      padding: 40px;
      max-width: 480px;
      width: 100%;
      box-shadow: 0 18px 40px rgba(4, 14, 12, 0.55), inset 0 1px 0 rgba(228, 238, 234, 0.08);
      text-align: center;
      display: flex;
      flex-direction: column;
      align-items: center;
    }
    .check-icon-wrap {
      width: 64px;
      height: 64px;
      border-radius: 50%;
      background: rgba(62, 142, 126, 0.24);
      border: 1px solid rgba(169, 205, 184, 0.4);
      display: flex;
      align-items: center;
      justify-content: center;
      margin-bottom: 20px;
      animation: pulseGlow 2s infinite ease-in-out;
      will-change: transform, opacity;
    }
    @keyframes pulseGlow {
      0%, 100% { transform: scale(1); opacity: 1; }
      50% { transform: scale(1.04); opacity: 0.85; }
    }
    .check-icon-wrap svg {
      width: 30px;
      height: 30px;
      color: var(--success);
    }
    h1 {
      font-size: 24px;
      font-weight: 800;
      letter-spacing: -0.02em;
      color: #e4eeea;
      margin-bottom: 8px;
    }
    p {
      font-size: 14px;
      color: var(--text-muted);
      line-height: 1.5;
      margin-bottom: 24px;
    }
    .progress-bar-wrap {
      width: 100%;
      height: 4px;
      background: rgba(228, 238, 234, 0.12);
      border-radius: 99px;
      overflow: hidden;
      margin-bottom: 24px;
    }
    .progress-bar-fill {
      width: 0%;
      height: 100%;
      background: linear-gradient(90deg, #3e8e7e, #a9cdb8, #e4eeea);
      border-radius: 99px;
      animation: fillBar 1.6s ease forwards;
    }
    @keyframes fillBar {
      0% { width: 0%; }
      100% { width: 100%; }
    }
    .btn-primary {
      width: 100%;
      background: var(--accent);
      color: var(--accent-dark);
      border: 1px solid rgba(228, 238, 234, 0.3);
      padding: 12px 20px;
      border-radius: 10px;
      font-weight: 700;
      font-size: 14px;
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      transition: background-color 0.2s ease, transform 0.2s ease;
    }
    .btn-primary:hover {
      background: #3e8e7e;
      color: #ffffff;
      transform: translateY(-1px);
    }
    .token-details-toggle {
      background: none;
      border: none;
      color: var(--text-muted);
      font-size: 12px;
      margin-top: 16px;
      cursor: pointer;
      display: flex;
      align-items: center;
      gap: 6px;
      transition: color 0.2s;
    }
    .token-details-toggle:hover { color: #e4eeea; }
    .token-details-card {
      display: none;
      width: 100%;
      text-align: left;
      margin-top: 16px;
      background: #0a1a18;
      border: 1px solid rgba(169, 205, 184, 0.22);
      border-radius: 12px;
      padding: 14px;
    }
    .token-label {
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      color: #a9cdb8;
      margin-bottom: 6px;
    }
    .token-box {
      font-family: 'JetBrains Mono', monospace;
      font-size: 11px;
      color: #e4eeea;
      word-break: break-all;
      background: rgba(8, 24, 22, 0.6);
      padding: 8px 10px;
      border-radius: 6px;
      max-height: 80px;
      overflow-y: auto;
      margin-bottom: 12px;
    }
  </style>
</head>
<body>
  <div class="glow-bg"></div>

  <div class="card">
    <div class="check-icon-wrap">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
        <polyline points="20 6 9 17 4 12"></polyline>
      </svg>
    </div>

    <h1>Authentication Successful</h1>
    <p id="statusMsg">Your session has been established. Redirecting to your dashboard...</p>

    <div class="progress-bar-wrap">
      <div class="progress-bar-fill"></div>
    </div>

    <a href="/" id="btnRedirect" class="btn-primary">
      <span>Continue to Dashboard</span>
      <span>&rarr;</span>
    </a>

    <button class="token-details-toggle" onclick="toggleTokens()">
      <span>Inspect tokens</span>
      <span id="toggleArrow">&#9662;</span>
    </button>

    <div class="token-details-card" id="tokenBoxCard">
      <div class="token-label">RS256 Access Token</div>
      <div class="token-box" id="atBox">Extracting...</div>
      <div class="token-label">Refresh Token</div>
      <div class="token-box" id="rtBox">Extracting...</div>
    </div>
  </div>

  <script>
    let at = '', rt = '';

    function handleTokens() {
      const hash = window.location.hash ? window.location.hash.substring(1) : '';
      const params = new URLSearchParams(hash);
      at = params.get('access_token') || '';
      rt = params.get('refresh_token') || '';

      if (at) {
        try {
          localStorage.setItem('amygdala_access_token', at);
          if (rt) localStorage.setItem('amygdala_refresh_token', rt);
          localStorage.setItem('amygdala_login_time', String(Date.now()));
        } catch(e) {}

        document.getElementById('atBox').innerText = at;
        document.getElementById('rtBox').innerText = rt || '—';

        // Smooth automatic redirection to dashboard after progress animation
        setTimeout(() => {
          window.location.href = '/';
        }, 1600);
      } else {
        document.getElementById('statusMsg').innerText = 'No credentials found in authorization response.';
        document.getElementById('atBox').innerText = 'None';
        document.getElementById('rtBox').innerText = 'None';
      }
    }

    function toggleTokens() {
      const box = document.getElementById('tokenBoxCard');
      const arrow = document.getElementById('toggleArrow');
      if (box.style.display === 'block') {
        box.style.display = 'none';
        arrow.innerHTML = '&#9662;';
      } else {
        box.style.display = 'block';
        arrow.innerHTML = '&#9652;';
      }
    }

    handleTokens();
  </script>
</body>
</html>`);
});

// Drop-in cross-origin helper script for hosted WebAuthn passkeys on ANY website
app.get('/amygdala-passkey.js', (_req, res) => {
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.send(`(function(global){
  'use strict';
  var scriptEl = document.currentScript;
  var defaultBase = (scriptEl && scriptEl.src) ? new URL(scriptEl.src).origin : '${env.APP_BASE_URL.replace(/\/$/, '')}';
  function openPasskey(opts, action) {
    opts = opts || {};
    var apiKey = String(opts.apiKey || '').trim();
    var baseUrl = String(opts.baseUrl || defaultBase).replace(/\\/$/, '');
    var mode = opts.mode || 'popup';
    if (!apiKey) return Promise.reject(new Error('AmygdalaPasskey requires { apiKey }'));
    if (mode === 'redirect') {
      var returnUrl = opts.redirectUri || (window.location.origin + window.location.pathname);
      window.location.href = baseUrl + '/passkey?action=' + encodeURIComponent(action) + '&api_key=' + encodeURIComponent(apiKey) + '&redirect_uri=' + encodeURIComponent(returnUrl);
      return new Promise(function(){});
    }
    var expectedOrigin = new URL(baseUrl).origin;
    var url = baseUrl + '/passkey?action=' + encodeURIComponent(action) + '&api_key=' + encodeURIComponent(apiKey) + '&origin=' + encodeURIComponent(window.location.origin);
    var popup = window.open(url, 'amygdala_passkey', 'width=460,height=480,menubar=no,toolbar=no,status=no');
    if (!popup) return Promise.reject(new Error('Popup blocked. Use mode: "redirect" instead.'));
    return new Promise(function(resolve, reject) {
      var settled = false;
      function cleanup() { window.removeEventListener('message', onMsg); clearInterval(timer); }
      function onMsg(ev) {
        if (ev.origin !== expectedOrigin || !ev.data || ev.data.type !== 'amygdala:passkey') return;
        if (settled) return; settled = true; cleanup();
        try { popup.close(); } catch (e) {}
        if (ev.data.error) reject(new Error(ev.data.error));
        else resolve(ev.data);
      }
      var timer = setInterval(function(){ if (popup.closed && !settled) { settled = true; cleanup(); reject(new Error('Passkey window closed.')); } }, 400);
      window.addEventListener('message', onMsg);
    });
  }
  global.AmygdalaPasskey = {
    login: function(opts) { return openPasskey(opts, 'login'); },
    register: function(opts) { return openPasskey(opts, 'register'); }
  };
})(window);`);
});

// Hosted WebAuthn passkey ceremony page (runs on Amygdala rpId for cross-domain clients)
app.get('/passkey', async (req, res) => {
  res.setHeader('Cross-Origin-Opener-Policy', 'unsafe-none');
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  const apiKey = String(req.query.api_key || '').trim();
  const originParam = String(req.query.origin || '').trim();
  const redirectUriParam = String(req.query.redirect_uri || '').trim();
  const action = req.query.action === 'register' ? 'register' : 'login';

  if (!apiKey) return res.status(400).send('Missing api_key parameter.');
  const hash = hashToken(apiKey);
  const clientRes = await query('SELECT id, name, allowed_origins FROM api_clients WHERE api_key_hash = $1', [hash]).catch(() => ({ rows: [] as any[] }));
  if (!clientRes.rows.length) return res.status(401).send('Invalid API key.');
  const client = clientRes.rows[0];
  let targetOrigin = '';
  let redirectUri = '';
  if (redirectUriParam) {
    try {
      const u = new URL(redirectUriParam);
      if (!isOriginAllowedForClient(u.origin, client.allowed_origins || [])) return res.status(403).send('Origin not allowed for this API key.');
      targetOrigin = u.origin;
      redirectUri = redirectUriParam;
    } catch { return res.status(400).send('Invalid redirect_uri.'); }
  } else if (originParam) {
    if (!isOriginAllowedForClient(originParam, client.allowed_origins || [])) return res.status(403).send('Origin not allowed for this API key.');
    targetOrigin = new URL(originParam).origin;
  } else {
    return res.status(400).send('Provide origin or redirect_uri.');
  }

  const safeAppName = String(client.name || 'Application').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c] || c));
  return res.send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Passkey — ${safeAppName}</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#f8fafc;font-family:system-ui,sans-serif;padding:24px}.card{max-width:400px;width:100%;background:#1e293b;border-radius:14px;padding:28px;text-align:center}button{background:#2563eb;color:#fff;border:0;padding:12px 20px;border-radius:8px;font-weight:600;cursor:pointer;margin-top:16px}p{color:#cbd5e1;font-size:14px}</style>
</head><body><div class="card"><h2>Passkey ${action === 'register' ? 'Setup' : 'Sign In'}</h2><p>${safeAppName} — hosted on Amygdala for secure domain-bound WebAuthn.</p><button id="go">Continue with Passkey</button><p id="msg"></p></div>
<script>
const API_KEY = ${JSON.stringify(apiKey).replace(/</g, '\\u003c')};
const ACTION = ${JSON.stringify(action)};
const TARGET_ORIGIN = ${JSON.stringify(targetOrigin).replace(/</g, '\\u003c')};
const REDIRECT_URI = ${JSON.stringify(redirectUri).replace(/</g, '\\u003c')};
const b64uToBuf = (s) => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
const bufToB64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
const done = (payload) => {
  if (REDIRECT_URI) {
    const u = new URL(REDIRECT_URI);
    u.hash = payload.code ? 'passkey_code=' + encodeURIComponent(payload.code) : 'auth_error=' + encodeURIComponent(payload.error || 'Passkey failed');
    location.href = u.toString();
  } else if (window.opener) {
    window.opener.postMessage({ type: 'amygdala:passkey', ...payload }, TARGET_ORIGIN);
    setTimeout(() => window.close(), 250);
  }
};
document.getElementById('go').onclick = async () => {
  const msg = document.getElementById('msg');
  try {
    if (ACTION !== 'login') { msg.textContent = 'Registration requires a Bearer access token via POST /v1/auth/passkey/register/options.'; return; }
    const optRes = await fetch('/v1/auth/passkey/login/options', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': API_KEY }, body: '{}' });
    const { challengeId, options } = await optRes.json();
    options.challenge = b64uToBuf(options.challenge);
    if (options.allowCredentials) options.allowCredentials = options.allowCredentials.map(c => ({ ...c, id: b64uToBuf(c.id) }));
    const cred = await navigator.credentials.get({ publicKey: options });
    const payload = { id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type, response: { authenticatorData: bufToB64u(cred.response.authenticatorData), clientDataJSON: bufToB64u(cred.response.clientDataJSON), signature: bufToB64u(cred.response.signature), userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null } };
    const verRes = await fetch('/v1/auth/passkey/login/verify', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': API_KEY }, body: JSON.stringify({ challengeId, response: payload, handoff: true }) });
    const data = await verRes.json();
    if (!verRes.ok) throw new Error(data.error || 'Passkey verification failed');
    msg.textContent = 'Verified! Returning...';
    done({ code: data.code });
  } catch (e) { msg.textContent = e.message; done({ error: e.message }); }
};
</script></body></html>`);
});

// Global error handler
app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  logger.error({ err }, 'Unhandled exception');
  res.status(500).json({ error: 'Internal server error' });
});

export default app;
