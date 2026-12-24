import crypto from 'crypto';
import { query } from '../db/client';
import { hashToken } from '../utils/crypto';
import { sendLoginOtpEmail, sendSignupOtpEmail, sendProjectOtpEmail } from './email.service';
import { logger } from '../utils/logger';

export const OTP_TTL_SECONDS = 300; // 5 minutes
export const SIGNUP_OTP_TTL_SECONDS = 600; // 10 minutes
export const OTP_MAX_ATTEMPTS = 5;
export const OTP_RESEND_COOLDOWN_SECONDS = 30;

export async function ensurePendingSignupsSchema(): Promise<void> {
  await query(`
    CREATE TABLE IF NOT EXISTS pending_signups (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      email TEXT NOT NULL,
      name TEXT,
      password_hash TEXT NOT NULL,
      client_id UUID REFERENCES api_clients(id) ON DELETE CASCADE,
      code_hash TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      verified BOOLEAN NOT NULL DEFAULT false,
      expires_at TIMESTAMPTZ NOT NULL,
      last_sent_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `);
  await query('ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS require_signup_otp BOOLEAN NOT NULL DEFAULT false');
  await query("ALTER TABLE pending_signups ADD COLUMN IF NOT EXISTS custom_data JSONB NOT NULL DEFAULT '{}'::jsonb");
}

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

  // Atomically reserve one verification attempt under row lock (prevents parallel brute-force TOCTOU)
  const attemptRes = await query(
    `UPDATE login_otp_codes
     SET attempts = attempts + 1
     WHERE id = $1
       AND user_id = $2
       AND used = false
       AND expires_at > now()
       AND attempts < $3
     RETURNING id, code_hash, attempts`,
    [challengeId, userId, OTP_MAX_ATTEMPTS]
  );

  if (attemptRes.rows.length === 0) {
    const check = await query(
      'SELECT used, expires_at, attempts FROM login_otp_codes WHERE id = $1 AND user_id = $2',
      [challengeId, userId]
    );
    if (check.rows.length === 0) {
      return { ok: false, status: 401, error: 'Verification challenge not found. Please sign in again.' };
    }
    const existing = check.rows[0];
    if (existing.used) {
      return { ok: false, status: 401, error: 'This verification code has already been used or invalidated. Please sign in again.' };
    }
    if (new Date(existing.expires_at).getTime() <= Date.now()) {
      await query('UPDATE login_otp_codes SET used = true WHERE id = $1 AND used = false', [challengeId]);
      return { ok: false, status: 401, error: 'Verification code expired. Please sign in again or resend a new code.' };
    }
    await query('UPDATE login_otp_codes SET used = true WHERE id = $1 AND used = false', [challengeId]);
    return { ok: false, status: 429, error: 'Too many invalid attempts. Please sign in again.' };
  }

  const row = attemptRes.rows[0];
  const currentAttempts = Number(row.attempts);
  const submittedHash = hashToken(cleanCode);

  if (!hashesEqual(submittedHash, row.code_hash)) {
    const exhausted = currentAttempts >= OTP_MAX_ATTEMPTS;
    if (exhausted) {
      await query('UPDATE login_otp_codes SET used = true WHERE id = $1 AND used = false', [row.id]);
    }
    return {
      ok: false,
      status: exhausted ? 429 : 401,
      error: exhausted
        ? 'Too many invalid attempts. Please sign in again.'
        : `Invalid verification code. ${OTP_MAX_ATTEMPTS - currentAttempts} attempt(s) remaining.`,
    };
  }

  // Atomically consume the OTP so concurrent valid submits succeed at most once
  const consumed = await query(
    `UPDATE login_otp_codes
     SET used = true
     WHERE id = $1 AND user_id = $2 AND used = false
     RETURNING id`,
    [row.id, userId]
  );
  if (consumed.rows.length === 0) {
    return { ok: false, status: 401, error: 'This verification code has already been used or invalidated. Please sign in again.' };
  }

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

export async function createAndSendPendingSignupOtp(params: {
  email: string;
  name: string | null;
  passwordHash: string;
  clientId: string | null;
  customData?: Record<string, any>;
  appName?: string;
}): Promise<{ pendingId: string; maskedEmail: string; expiresInSeconds: number; delivered: boolean; error?: string }> {
  await ensurePendingSignupsSchema();
  const { email, name, passwordHash, clientId, customData, appName } = params;

  // Invalidate prior pending signups for this email + tenant
  if (clientId) {
    await query('UPDATE pending_signups SET verified = true WHERE LOWER(email) = LOWER($1) AND client_id = $2 AND verified = false', [email, clientId]);
  } else {
    await query('UPDATE pending_signups SET verified = true WHERE LOWER(email) = LOWER($1) AND client_id IS NULL AND verified = false', [email]);
  }

  const code = generateOtpCode();
  const codeHash = hashToken(code);
  const expiresAt = new Date(Date.now() + SIGNUP_OTP_TTL_SECONDS * 1000);

  const inserted = await query(
    `INSERT INTO pending_signups (email, name, password_hash, client_id, custom_data, code_hash, expires_at, last_sent_at)
     VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, now())
     RETURNING id`,
    [email, name, passwordHash, clientId || null, JSON.stringify(customData || {}), codeHash, expiresAt]
  );

  const pendingId: string = inserted.rows[0].id;
  // Never return or log the plaintext OTP code
  const delivery = await sendSignupOtpEmail(email, code, appName);
  if (!delivery.delivered) {
    logger.warn({ clientId: clientId || null, providerError: delivery.error }, 'Signup OTP email delivery failed');
  } else {
    logger.info({ clientId: clientId || null, provider: delivery.provider }, 'Signup OTP email dispatched');
  }

  return {
    pendingId,
    maskedEmail: maskEmail(email),
    expiresInSeconds: SIGNUP_OTP_TTL_SECONDS,
    delivered: delivery.delivered,
    error: delivery.error,
  };
}

export async function verifyPendingSignupOtp(params: {
  pendingId: string;
  code: string;
}): Promise<{
  ok: boolean;
  status?: number;
  error?: string;
  signup?: { email: string; name: string | null; passwordHash: string; clientId: string | null; customData: Record<string, any> };
}> {
  await ensurePendingSignupsSchema();
  const cleanCode = String(params.code || '').trim();
  if (!/^\d{6}$/.test(cleanCode)) {
    return { ok: false, status: 400, error: 'Enter a valid 6-digit verification code.' };
  }

  // Atomically reserve one verification attempt under row lock
  const attemptRes = await query(
    `UPDATE pending_signups
     SET attempts = attempts + 1
     WHERE id = $1
       AND verified = false
       AND expires_at > now()
       AND attempts < $2
     RETURNING id, email, name, password_hash, client_id, COALESCE(custom_data, '{}'::jsonb) AS custom_data, code_hash, attempts`,
    [params.pendingId, OTP_MAX_ATTEMPTS]
  );

  if (attemptRes.rows.length === 0) {
    const check = await query(
      'SELECT verified, expires_at, attempts FROM pending_signups WHERE id = $1',
      [params.pendingId]
    );
    if (check.rows.length === 0) {
      return { ok: false, status: 401, error: 'Signup verification session not found. Please sign up again.' };
    }
    const existing = check.rows[0];
    if (existing.verified) {
      return { ok: false, status: 401, error: 'This verification code has already been used or invalidated. Please sign up again.' };
    }
    if (new Date(existing.expires_at).getTime() <= Date.now()) {
      await query('UPDATE pending_signups SET verified = true WHERE id = $1 AND verified = false', [params.pendingId]);
      return { ok: false, status: 401, error: 'Verification code expired. Please sign up again.' };
    }
    await query('UPDATE pending_signups SET verified = true WHERE id = $1 AND verified = false', [params.pendingId]);
    return { ok: false, status: 429, error: 'Too many invalid attempts. Please sign up again.' };
  }

  const row = attemptRes.rows[0];
  const currentAttempts = Number(row.attempts);
  const submittedHash = hashToken(cleanCode);

  if (!hashesEqual(submittedHash, row.code_hash)) {
    const exhausted = currentAttempts >= OTP_MAX_ATTEMPTS;
    if (exhausted) {
      await query('UPDATE pending_signups SET verified = true WHERE id = $1 AND verified = false', [row.id]);
    }
    return {
      ok: false,
      status: exhausted ? 429 : 401,
      error: exhausted
        ? 'Too many invalid attempts. Please sign up again.'
        : `Invalid verification code. ${OTP_MAX_ATTEMPTS - currentAttempts} attempt(s) remaining.`,
    };
  }

  // Atomically consume pending signup so concurrent submits succeed at most once
  const consumed = await query(
    `UPDATE pending_signups
     SET verified = true
     WHERE id = $1 AND verified = false
     RETURNING email, name, password_hash, client_id, COALESCE(custom_data, '{}'::jsonb) AS custom_data`,
    [row.id]
  );
  if (consumed.rows.length === 0) {
    return { ok: false, status: 401, error: 'This verification code has already been used or invalidated. Please sign up again.' };
  }

  const finalRow = consumed.rows[0];
  return {
    ok: true,
    signup: {
      email: finalRow.email,
      name: finalRow.name || null,
      passwordHash: finalRow.password_hash,
      clientId: finalRow.client_id || null,
      customData: finalRow.custom_data && typeof finalRow.custom_data === 'object' ? finalRow.custom_data : {},
    },
  };
}

export async function resendPendingSignupOtp(params: {
  pendingId: string;
  appName?: string;
}): Promise<{ ok: boolean; status?: number; error?: string; expiresInSeconds?: number; maskedEmail?: string }> {
  await ensurePendingSignupsSchema();
  const res = await query(
    'SELECT id, email, verified, last_sent_at FROM pending_signups WHERE id = $1',
    [params.pendingId]
  );
  if (res.rows.length === 0 || res.rows[0].verified) {
    return { ok: false, status: 401, error: 'Signup verification session expired. Please sign up again.' };
  }

  const row = res.rows[0];
  const elapsedSec = (Date.now() - new Date(row.last_sent_at).getTime()) / 1000;
  if (elapsedSec < OTP_RESEND_COOLDOWN_SECONDS) {
    const wait = Math.ceil(OTP_RESEND_COOLDOWN_SECONDS - elapsedSec);
    return { ok: false, status: 429, error: `Please wait ${wait}s before requesting a new code.` };
  }

  const code = generateOtpCode();
  const codeHash = hashToken(code);
  const expiresAt = new Date(Date.now() + SIGNUP_OTP_TTL_SECONDS * 1000);

  await query(
    'UPDATE pending_signups SET code_hash = $1, attempts = 0, expires_at = $2, last_sent_at = now() WHERE id = $3',
    [codeHash, expiresAt, row.id]
  );

  const delivery = await sendSignupOtpEmail(row.email, code, params.appName);
  if (!delivery.delivered) {
    return { ok: false, status: 503, error: 'Could not send verification email right now. Please try again.' };
  }

  return { ok: true, expiresInSeconds: SIGNUP_OTP_TTL_SECONDS, maskedEmail: maskEmail(row.email) };
}

export async function ensureProjectOtpSchema(): Promise<void> {
  await query(`
    CREATE TABLE IF NOT EXISTS project_otp_challenges (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      client_id UUID REFERENCES api_clients(id) ON DELETE CASCADE,
      email TEXT NOT NULL,
      purpose TEXT NOT NULL DEFAULT 'verification',
      code_hash TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      used BOOLEAN NOT NULL DEFAULT false,
      expires_at TIMESTAMPTZ NOT NULL,
      last_sent_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `);
}

export async function createAndSendProjectOtp(params: {
  clientId: string | null;
  email: string;
  projectName: string;
  purpose: string;
  ttlMinutes?: number;
}): Promise<{ challengeId: string; maskedEmail: string; expiresInSeconds: number; delivered: boolean; error?: string }> {
  await ensureProjectOtpSchema();
  const { clientId, email, projectName, purpose } = params;
  const safeTtlMin = Math.max(1, Math.min(30, Math.round(Number(params.ttlMinutes) || 10)));
  const ttlSeconds = safeTtlMin * 60;

  if (clientId) {
    await query(
      'UPDATE project_otp_challenges SET used = true WHERE client_id = $1 AND LOWER(email) = LOWER($2) AND purpose = $3 AND used = false',
      [clientId, email, purpose]
    );
  } else {
    await query(
      'UPDATE project_otp_challenges SET used = true WHERE client_id IS NULL AND LOWER(email) = LOWER($1) AND purpose = $2 AND used = false',
      [email, purpose]
    );
  }

  const code = generateOtpCode();
  const codeHash = hashToken(code);
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000);

  const inserted = await query(
    `INSERT INTO project_otp_challenges (client_id, email, purpose, code_hash, expires_at, last_sent_at)
     VALUES ($1, $2, $3, $4, $5, now())
     RETURNING id`,
    [clientId, email, purpose, codeHash, expiresAt]
  );

  const challengeId: string = inserted.rows[0].id;
  const delivery = await sendProjectOtpEmail(email, code, projectName, purpose, safeTtlMin);
  if (!delivery.delivered) {
    logger.warn({ clientId, projectName, providerError: delivery.error }, 'Project OTP email delivery failed');
  } else {
    logger.info({ clientId, projectName, provider: delivery.provider }, 'Project OTP email dispatched');
  }

  return {
    challengeId,
    maskedEmail: maskEmail(email),
    expiresInSeconds: ttlSeconds,
    delivered: delivery.delivered,
    error: delivery.error,
  };
}

export async function verifyProjectOtp(params: {
  challengeId: string;
  clientId: string | null;
  code: string;
}): Promise<{
  ok: boolean;
  status?: number;
  error?: string;
  challenge?: { email: string; purpose: string };
}> {
  await ensureProjectOtpSchema();
  const cleanCode = String(params.code || '').trim();
  if (!/^\d{6}$/.test(cleanCode)) {
    return { ok: false, status: 400, error: 'Enter a valid 6-digit verification code.' };
  }

  // Atomically reserve one verification attempt under row lock
  const attemptRes = params.clientId
    ? await query(
        `UPDATE project_otp_challenges
         SET attempts = attempts + 1
         WHERE id = $1
           AND client_id = $2
           AND used = false
           AND expires_at > now()
           AND attempts < $3
         RETURNING id, email, purpose, code_hash, attempts`,
        [params.challengeId, params.clientId, OTP_MAX_ATTEMPTS]
      )
    : await query(
        `UPDATE project_otp_challenges
         SET attempts = attempts + 1
         WHERE id = $1
           AND client_id IS NULL
           AND used = false
           AND expires_at > now()
           AND attempts < $2
         RETURNING id, email, purpose, code_hash, attempts`,
        [params.challengeId, OTP_MAX_ATTEMPTS]
      );

  if (attemptRes.rows.length === 0) {
    const check = params.clientId
      ? await query(
          'SELECT used, expires_at, attempts FROM project_otp_challenges WHERE id = $1 AND client_id = $2',
          [params.challengeId, params.clientId]
        )
      : await query(
          'SELECT used, expires_at, attempts FROM project_otp_challenges WHERE id = $1 AND client_id IS NULL',
          [params.challengeId]
        );
    if (check.rows.length === 0) {
      return { ok: false, status: 401, error: 'Verification challenge not found. Please request a new code.' };
    }
    const existing = check.rows[0];
    if (existing.used) {
      return { ok: false, status: 401, error: 'This verification code has already been used or invalidated.' };
    }
    if (new Date(existing.expires_at).getTime() <= Date.now()) {
      await query('UPDATE project_otp_challenges SET used = true WHERE id = $1 AND used = false', [params.challengeId]);
      return { ok: false, status: 401, error: 'Verification code expired. Please request a new code.' };
    }
    await query('UPDATE project_otp_challenges SET used = true WHERE id = $1 AND used = false', [params.challengeId]);
    return { ok: false, status: 429, error: 'Too many invalid attempts. Please request a new code.' };
  }

  const row = attemptRes.rows[0];
  const currentAttempts = Number(row.attempts);
  const submittedHash = hashToken(cleanCode);

  if (!hashesEqual(submittedHash, row.code_hash)) {
    const exhausted = currentAttempts >= OTP_MAX_ATTEMPTS;
    if (exhausted) {
      await query('UPDATE project_otp_challenges SET used = true WHERE id = $1 AND used = false', [row.id]);
    }
    return {
      ok: false,
      status: exhausted ? 429 : 401,
      error: exhausted
        ? 'Too many invalid attempts. Please request a new code.'
        : `Invalid verification code. ${OTP_MAX_ATTEMPTS - currentAttempts} attempt(s) remaining.`,
    };
  }

  // Atomically consume project OTP so concurrent valid submits succeed at most once
  const consumed = await query(
    `UPDATE project_otp_challenges
     SET used = true
     WHERE id = $1 AND used = false
     RETURNING email, purpose`,
    [row.id]
  );
  if (consumed.rows.length === 0) {
    return { ok: false, status: 401, error: 'This verification code has already been used or invalidated.' };
  }

  return { ok: true, challenge: { email: consumed.rows[0].email, purpose: consumed.rows[0].purpose } };
}

export async function resendProjectOtp(params: {
  challengeId: string;
  clientId: string | null;
  projectName: string;
  ttlMinutes?: number;
}): Promise<{ ok: boolean; status?: number; error?: string; expiresInSeconds?: number; maskedEmail?: string; purpose?: string }> {
  await ensureProjectOtpSchema();
  const res = params.clientId
    ? await query(
        'SELECT id, email, purpose, used, last_sent_at FROM project_otp_challenges WHERE id = $1 AND client_id = $2',
        [params.challengeId, params.clientId]
      )
    : await query(
        'SELECT id, email, purpose, used, last_sent_at FROM project_otp_challenges WHERE id = $1 AND client_id IS NULL',
        [params.challengeId]
      );

  if (res.rows.length === 0 || res.rows[0].used) {
    return { ok: false, status: 401, error: 'Verification session expired. Please request a new code.' };
  }

  const row = res.rows[0];
  const elapsedSec = (Date.now() - new Date(row.last_sent_at).getTime()) / 1000;
  if (elapsedSec < OTP_RESEND_COOLDOWN_SECONDS) {
    const wait = Math.ceil(OTP_RESEND_COOLDOWN_SECONDS - elapsedSec);
    return { ok: false, status: 429, error: `Please wait ${wait}s before requesting a new code.` };
  }

  const safeTtlMin = Math.max(1, Math.min(30, Math.round(Number(params.ttlMinutes) || 10)));
  const ttlSeconds = safeTtlMin * 60;
  const code = generateOtpCode();
  const codeHash = hashToken(code);
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000);

  await query(
    'UPDATE project_otp_challenges SET code_hash = $1, attempts = 0, expires_at = $2, last_sent_at = now() WHERE id = $3',
    [codeHash, expiresAt, row.id]
  );

  const delivery = await sendProjectOtpEmail(row.email, code, params.projectName, row.purpose, safeTtlMin);
  if (!delivery.delivered) {
    return { ok: false, status: 503, error: 'Could not send verification email right now. Please try again.' };
  }

  return {
    ok: true,
    expiresInSeconds: ttlSeconds,
    maskedEmail: maskEmail(row.email),
    purpose: row.purpose,
  };
}
