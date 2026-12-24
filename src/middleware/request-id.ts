import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';

const SAFE_REQUEST_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export function resolveRequestId(rawHeader?: string | string[]): string {
  const value = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (SAFE_REQUEST_ID_RE.test(trimmed)) return trimmed;
  }
  return crypto.randomUUID();
}

export function requestIdMiddleware(req: Request, res: Response, next: NextFunction): void {
  const requestId = resolveRequestId(req.headers['x-request-id']);
  req.requestId = requestId;
  (req as any).id = requestId;
  res.setHeader('X-Request-Id', requestId);
  next();
}
