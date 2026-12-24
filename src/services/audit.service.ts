import type { Request } from 'express';
import { query } from '../db/client';
import { logger } from '../utils/logger';

const SENSITIVE_KEY_RE = /(password|passwd|secret|token|otp|apikey|api_key|authorization|cookie|recoverycode|recovery_code|privatekey|private_key|signature)/i;

export function sanitizeAuditMetadata(input: unknown, depth: number = 0): Record<string, unknown> {
  if (depth > 4 || !input || typeof input !== 'object' || Array.isArray(input)) {
    return {};
  }
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input as Record<string, unknown>)) {
    if (SENSITIVE_KEY_RE.test(key)) {
      out[key] = '[REDACTED]';
      continue;
    }
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      out[key] = sanitizeAuditMetadata(value, depth + 1);
    } else if (Array.isArray(value)) {
      out[key] = value.slice(0, 25).map((item) =>
        item && typeof item === 'object' ? sanitizeAuditMetadata(item, depth + 1) : item
      );
    } else if (typeof value === 'string') {
      out[key] = value.slice(0, 300);
    } else {
      out[key] = value;
    }
  }
  return out;
}

export interface AuditEventInput {
  req?: Request;
  eventType: string;
  actorUserId?: string | null;
  targetUserId?: string | null;
  clientId?: string | null;
  outcome?: 'success' | 'failure' | 'blocked';
  metadata?: Record<string, unknown>;
}

/**
 * Append-only security audit writer. Never throws into request handlers.
 */
export async function recordAuditEvent(event: AuditEventInput): Promise<void> {
  try {
    const requestId = event.req?.requestId || null;
    const ipAddress = event.req?.ip || null;
    const userAgent = event.req?.header('user-agent')?.slice(0, 300) || null;
    const safeMeta = sanitizeAuditMetadata(event.metadata || {});
    const outcome = event.outcome || 'success';

    await query(
      `INSERT INTO security_audit_logs
         (request_id, event_type, actor_user_id, target_user_id, client_id, ip_address, user_agent, outcome, metadata)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)`,
      [
        requestId,
        String(event.eventType || 'unknown').slice(0, 120),
        event.actorUserId || null,
        event.targetUserId || null,
        event.clientId || null,
        ipAddress,
        userAgent,
        outcome,
        JSON.stringify(safeMeta),
      ]
    );
  } catch (err) {
    logger.warn({ err, eventType: event.eventType }, 'Could not persist security audit event');
  }
}
