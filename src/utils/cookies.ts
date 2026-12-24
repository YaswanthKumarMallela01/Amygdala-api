import { Request, Response } from 'express';

export const REFRESH_COOKIE_NAME = 'amygdala_refresh';
export const CONSOLE_SESSION_COOKIE_NAME = 'amygdala_console_session';
export const OAUTH_CSRF_COOKIE_NAME = 'amygdala_oauth_csrf';

const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;
const FIFTEEN_MINUTES_MS = 15 * 60 * 1000;

function isSecureRequest(req: Request): boolean {
  return (
    process.env.NODE_ENV === 'production' ||
    req.secure ||
    req.header('x-forwarded-proto') === 'https'
  );
}

export function parseCookieHeader(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

export function setRefreshCookie(req: Request, res: Response, refreshToken: string): void {
  res.cookie(REFRESH_COOKIE_NAME, refreshToken, {
    httpOnly: true,
    secure: isSecureRequest(req),
    sameSite: 'lax',
    path: '/',
    maxAge: THIRTY_DAYS_MS,
  });
}

export function clearRefreshCookie(req: Request, res: Response): void {
  res.clearCookie(REFRESH_COOKIE_NAME, {
    httpOnly: true,
    secure: isSecureRequest(req),
    sameSite: 'lax',
    path: '/',
  });
}

export function setConsoleSessionCookie(req: Request, res: Response, accessToken: string): void {
  res.cookie(CONSOLE_SESSION_COOKIE_NAME, accessToken, {
    httpOnly: true,
    secure: isSecureRequest(req),
    sameSite: 'lax',
    path: '/',
    maxAge: FIFTEEN_MINUTES_MS,
  });
}

export function clearConsoleSessionCookie(req: Request, res: Response): void {
  res.clearCookie(CONSOLE_SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: isSecureRequest(req),
    sameSite: 'lax',
    path: '/',
  });
}

export function setOAuthCsrfCookie(req: Request, res: Response, csrfToken: string): void {
  res.cookie(OAUTH_CSRF_COOKIE_NAME, csrfToken, {
    httpOnly: true,
    secure: isSecureRequest(req),
    sameSite: 'lax',
    path: '/oauth',
    maxAge: FIFTEEN_MINUTES_MS,
  });
}
