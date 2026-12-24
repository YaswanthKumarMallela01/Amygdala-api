import { query } from '../db/client';
import { env } from '../config/env';

export const FREE_TIER_MAX_API_KEYS = 3;
export const DEFAULT_UNLIMITED_EMAILS = ['yashwanthkumarmallela@gmail.com'];
export const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isUnlimitedKeyEmail(email?: string | null): boolean {
  if (!email) return false;
  const normalized = email.trim().toLowerCase();
  const configured = (env.UNLIMITED_API_KEY_EMAILS || '')
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
  return DEFAULT_UNLIMITED_EMAILS.includes(normalized) || configured.includes(normalized);
}

export async function getUserKeyQuota(
  userId: string
): Promise<{ unlimited: boolean; limit: number | null }> {
  const userResult = await query(
    'SELECT email, email_verified, client_id FROM users WHERE id = $1',
    [userId]
  );
  const user = userResult.rows[0];
  const isUnlimited =
    !!user &&
    user.client_id === null &&
    user.email_verified === true &&
    isUnlimitedKeyEmail(user.email);

  return isUnlimited
    ? { unlimited: true, limit: null }
    : { unlimited: false, limit: FREE_TIER_MAX_API_KEYS };
}

export function isMissingColumnError(err: any): boolean {
  return err?.code === '42703';
}
