import { Request, Response, NextFunction } from 'express';
import { verifyTurnstileTokenDetailed, formatTurnstileErrorMessage } from '../services/turnstile.service';
import { getFailedLoginAttempts } from '../services/redis.service';
import { logger } from '../utils/logger';

function getTrimmedTurnstileToken(body: any): string {
  return typeof body?.turnstileToken === 'string' ? body.turnstileToken.trim() : '';
}

function sendTurnstileFailure(
  res: Response,
  message: string,
  errorCodes: string[],
  code: 'TURNSTILE_REQUIRED' | 'TURNSTILE_FAILED'
) {
  return res.status(403).json({
    error: message,
    code,
    errorCodes,
  });
}

export function turnstileRequired() {
  return async (req: Request, res: Response, next: NextFunction) => {
    const turnstileToken = getTrimmedTurnstileToken(req.body);
    const clientId = req.apiClient?.id || null;
    const routePath = `${req.baseUrl}${req.path}`;

    if (!turnstileToken) {
      const errorCodes = ['missing-input-response'];
      logger.warn({ path: routePath, clientId, hasToken: false, errorCodes }, 'Turnstile token missing');
      return sendTurnstileFailure(res, formatTurnstileErrorMessage(errorCodes), errorCodes, 'TURNSTILE_REQUIRED');
    }

    try {
      const result = await verifyTurnstileTokenDetailed(turnstileToken);
      if (!result.success) {
        logger.warn(
          {
            path: routePath,
            clientId,
            hasToken: true,
            tokenLength: turnstileToken.length,
            errorCodes: result.errorCodes,
            hostname: result.hostname,
            mode: result.mode,
          },
          'Turnstile verification rejected request'
        );
        return sendTurnstileFailure(res, result.message, result.errorCodes, 'TURNSTILE_FAILED');
      }
      next();
    } catch (error) {
      logger.error({ err: error, path: routePath, clientId }, 'Turnstile verification error');
      return res.status(500).json({ error: 'Internal server error' });
    }
  };
}

export function turnstileConditional() {
  return async (req: Request, res: Response, next: NextFunction) => {
    const email = typeof req.body?.email === 'string' ? req.body.email : '';
    const turnstileToken = getTrimmedTurnstileToken(req.body);
    const ip = req.ip || req.connection.remoteAddress;
    const key = email ? `login_attempts:${email}` : `login_attempts:${ip}`;
    const clientId = req.apiClient?.id || null;
    const routePath = `${req.baseUrl}${req.path}`;

    try {
      const attempts = await getFailedLoginAttempts(key);
      if (attempts >= 3) {
        if (!turnstileToken) {
          const errorCodes = ['missing-input-response'];
          logger.warn(
            { path: routePath, clientId, hasToken: false, attempts, errorCodes },
            'Conditional Turnstile token missing'
          );
          return sendTurnstileFailure(res, formatTurnstileErrorMessage(errorCodes), errorCodes, 'TURNSTILE_REQUIRED');
        }
        const result = await verifyTurnstileTokenDetailed(turnstileToken);
        if (!result.success) {
          logger.warn(
            {
              path: routePath,
              clientId,
              hasToken: true,
              tokenLength: turnstileToken.length,
              attempts,
              errorCodes: result.errorCodes,
              hostname: result.hostname,
              mode: result.mode,
            },
            'Conditional Turnstile verification rejected request'
          );
          return sendTurnstileFailure(res, result.message, result.errorCodes, 'TURNSTILE_FAILED');
        }
      }
      next();
    } catch (error) {
      logger.error({ err: error, path: routePath, clientId }, 'Turnstile conditional verification error');
      return res.status(500).json({ error: 'Internal server error' });
    }
  };
}
