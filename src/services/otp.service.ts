import crypto from 'crypto';
import { query } from '../db/client';
import { hashToken } from '../utils/crypto';
import { sendLoginOtpEmail } from './email.service';
import { logger } from '../utils/logger';

export const OTP_TTL_SECONDS = 300; // 5 minutes
export const OTP_MAX_ATTEMPTS = 5;
export const OTP_RESEND_COOLDOWN_SECONDS = 30;

export async function ensureOtpSchema(): Promise<void> {
  await query(`
    CREATE TABLE IF NOT EXISTS login_otp_codes (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      client_id UUID REFERENCES api_clients(id) ON DELETE CASCADE,
      code_hash TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      used BOOLEAN NOT NULL DEFAULT false,
      expires_at TIMESTAMPTZ NOT NULL,
      last_sent_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `);
  await query('ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS require_login_otp BOOLEAN NOT NULL DEFAULT false');
  await query('ALTER TABLE tenant_login_sessions ALTER COLUMN client_id DROP NOT NULL');
}

export function generateOtpCode(): string {
  return String(crypto.randomInt(100000, 1000000));
}

export function maskEmail(email: string): string {
  const parts = String(email || '').split('@');
  if (parts.length !== 2) return '***';
  const [local, domain] = parts;
  if (local.length <= 2) return `${local[0] || '*'}***@${domain}`;
  return `${local.slice(0, 2)}${'*'.repeat(Math.min(5, Math.max(2, local.length - 2)))}@${domain}`;
}

function hashesEqual(hexA: string, hexB: string): boolean {
  try {
    const a = Buffer.from(hexA, 'hex');
    const b = Buffer.from(hexB, 'hex');
    if (a.length !== b.length || a.length === 0) return false;
    return crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

export async function createAndSendLoginOtp(params: {
  userId: string;
  email: string;
  clientId?: string | null;
  appName?: string;
}): Promise<{ challengeId: string; maskedEmail: string; expiresInSeconds: number; delivered: boolean; error?: string }> {
  await ensureOtpSchema();

  const { userId, email, clientId, appName } = params;
  // Invalidate any older pending OTP challenges for this user
  await query('UPDATE login_otp_codes SET used = true WHERE user_id = $1 AND used = false', [userId]);

  const code = generateOtpCode();
  const codeHash = hashToken(code);
  const expiresAt = new Date(Date.now() + OTP_TTL_SECONDS * 1000);

  const inserted = await query(
    `INSERT INTO login_otp_codes (user_id, client_id, code_hash, expires_at, last_sent_at)
     VALUES ($1, $2, $3, $4, now())
     RETURNING id`,
    [userId, clientId || null, codeHash, expiresAt]
  );

  const challengeId: string = inserted.rows[0].id;
  // Send ONLY via email — NEVER return or log the plaintext OTP code
  const delivery = await sendLoginOtpEmail(email, code, appName);
  if (!delivery.delivered) {
    logger.warn({ userId, clientId: clientId || null, providerError: delivery.error }, 'Login OTP email delivery failed');
  } else {
    logger.info({ userId, clientId: clientId || null, provider: delivery.provider }, 'Login OTP email dispatched');
  }

  return {
    challengeId,
    maskedEmail: maskEmail(email),
    expiresInSeconds: OTP_TTL_SECONDS,
    delivered: delivery.delivered,
    error: delivery.error,
  };
}

export async function verifyLoginOtp(params: {
  challengeId: string;
  userId: string;
  code: string;
}): Promise<{ ok: boolean; error?: string; status?: number }> {
  await ensureOtpSchema();
  const { challengeId, userId, code } = params;
  const cleanCode = String(code || '').trim();
  if (!/^\d{6}$/.test(cleanCode)) {
    return { ok: false, status: 400, error: 'Enter a valid 6-digit verification code.' };
  }

  const res = await query(
    `SELECT id, code_hash, attempts, used, expires_at
     FROM login_otp_codes
     WHERE id = $1 AND user_id = $2`,
    [challengeId, userId]
  );

  if (res.rows.length === 0) {
    return { ok: false, status: 401, error: 'Verification challenge not found. Please sign in again.' };
  }

  const row = res.rows[0];
  if (row.used) {
    return { ok: false, status: 401, error: 'This verification code has already been used or invalidated. Please sign in again.' };
  }
  if (new Date(row.expires_at).getTime() <= Date.now()) {
    await query('UPDATE login_otp_codes SET used = true WHERE id = $1', [row.id]);
    return { ok: false, status: 401, error: 'Verification code expired. Please sign in again or resend a new code.' };
  }
  if (row.attempts >= OTP_MAX_ATTEMPTS) {
    await query('UPDATE login_otp_codes SET used = true WHERE id = $1', [row.id]);
    return { ok: false, status: 429, error: 'Too many invalid attempts. Please sign in again.' };
  }

  const submittedHash = hashToken(cleanCode);
  if (!hashesEqual(submittedHash, row.code_hash)) {
    const nextAttempts = Number(row.attempts) + 1;
    const exhausted = nextAttempts >= OTP_MAX_ATTEMPTS;
    await query(
      'UPDATE login_otp_codes SET attempts = $1, used = $2 WHERE id = $3',
      [nextAttempts, exhausted, row.id]
    );
    return {
      ok: false,
      status: exhausted ? 429 : 401,
      error: exhausted
        ? 'Too many invalid attempts. Please sign in again.'
        : `Invalid verification code. ${OTP_MAX_ATTEMPTS - nextAttempts} attempt(s) remaining.`,
    };
  }

  await query('UPDATE login_otp_codes SET used = true WHERE id = $1', [row.id]);
  return { ok: true };
}

export async function resendLoginOtp(params: {
  challengeId: string;
  userId: string;
  email: string;
  appName?: string;
}): Promise<{ ok: boolean; status?: number; error?: string; expiresInSeconds?: number; maskedEmail?: string }> {
  await ensureOtpSchema();
  const { challengeId, userId, email, appName } = params;

  const res = await query(
    'SELECT id, used, last_sent_at FROM login_otp_codes WHERE id = $1 AND user_id = $2',
    [challengeId, userId]
  );
  if (res.rows.length === 0 || res.rows[0].used) {
    return { ok: false, status: 401, error: 'Verification session expired. Please sign in again.' };
  }

  const elapsedSec = (Date.now() - new Date(res.rows[0].last_sent_at).getTime()) / 1000;
  if (elapsedSec < OTP_RESEND_COOLDOWN_SECONDS) {
    const wait = Math.ceil(OTP_RESEND_COOLDOWN_SECONDS - elapsedSec);
    return { ok: false, status: 429, error: `Please wait ${wait}s before requesting a new code.` };
  }

  const code = generateOtpCode();
  const codeHash = hashToken(code);
  const expiresAt = new Date(Date.now() + OTP_TTL_SECONDS * 1000);

  await query(
    `UPDATE login_otp_codes
     SET code_hash = $1, attempts = 0, expires_at = $2, last_sent_at = now()
     WHERE id = $3`,
    [codeHash, expiresAt, challengeId]
  );

  const delivery = await sendLoginOtpEmail(email, code, appName);
  if (!delivery.delivered) {
    return { ok: false, status: 503, error: 'Could not send verification email right now. Please try again.' };
  }

  return { ok: true, expiresInSeconds: OTP_TTL_SECONDS, maskedEmail: maskEmail(email) };
}
