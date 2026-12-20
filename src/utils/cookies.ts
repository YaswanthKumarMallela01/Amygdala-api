import { Request, Response } from 'express';

export const REFRESH_COOKIE_NAME = 'amygdala_refresh';
const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;

function isSecureRequest(req: Request): boolean {
  return (
    process.env.NODE_ENV === 'production' ||
    req.secure ||
    req.header('x-forwarded-proto') === 'https'
  );
}

/**
 * Sets the refresh token inside an HttpOnly, SameSite=Lax (and Secure on HTTPS/prod) cookie
 * while preserving the JSON token response for API/SPA clients.
 */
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
