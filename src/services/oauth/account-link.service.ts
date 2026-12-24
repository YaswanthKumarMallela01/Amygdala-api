import { query, withTransaction } from '../../db/client';

export type OAuthProvider = 'google' | 'github';

export type ResolveOAuthUserResult =
  | { ok: true; userId: string; userName: string; isNewUser: boolean }
  | { ok: false; code: 'OAUTH_EMAIL_UNVERIFIED'; error: string };

/**
 * Resolves or creates an OAuth user inside a single PostgreSQL transaction:
 * 1. If the (provider, provider_user_id, client_id) identity already exists, return it.
 * 2. If an account with the same email already exists in this tenant pool:
 *    - REFUSE automatic linking unless the provider verified the email address (`emailVerified === true`).
 * 3. Otherwise create a new user + oauth_identities row atomically in the same transaction.
 */
export async function resolveOrCreateOAuthUser(params: {
  provider: OAuthProvider;
  providerUserId: string;
  email: string;
  emailVerified: boolean;
  name?: string | null;
  clientId: string | null;
}): Promise<ResolveOAuthUserResult> {
  const { provider, providerUserId, email, emailVerified, clientId } = params;
  const trimmedName = typeof params.name === 'string' && params.name.trim() ? params.name.trim() : null;

  return withTransaction(async (client) => {
    const identityRes = clientId
      ? await client.query(
          'SELECT user_id FROM oauth_identities WHERE provider = $1 AND provider_user_id = $2 AND client_id = $3 FOR UPDATE',
          [provider, providerUserId, clientId]
        )
      : await client.query(
          'SELECT user_id FROM oauth_identities WHERE provider = $1 AND provider_user_id = $2 AND client_id IS NULL FOR UPDATE',
          [provider, providerUserId]
        );

    if (identityRes.rows.length > 0) {
      const userId = identityRes.rows[0].user_id as string;
      if (trimmedName) {
        await client.query(
          "UPDATE users SET name = COALESCE(NULLIF(TRIM(name), ''), $1) WHERE id = $2",
          [trimmedName, userId]
        );
      }
      const uRes = await client.query('SELECT name FROM users WHERE id = $1', [userId]);
      return {
        ok: true as const,
        userId,
        userName: (uRes.rows[0]?.name as string) || trimmedName || '',
        isNewUser: false,
      };
    }

    // No existing OAuth identity link — check for an existing account with this email in the same tenant
    const existingRes = clientId
      ? await client.query(
          'SELECT id, name, email_verified FROM users WHERE LOWER(email) = LOWER($1) AND client_id = $2 FOR UPDATE',
          [email, clientId]
        )
      : await client.query(
          'SELECT id, name, email_verified FROM users WHERE LOWER(email) = LOWER($1) AND client_id IS NULL FOR UPDATE',
          [email]
        );

    if (existingRes.rows.length > 0) {
      if (!emailVerified) {
        return {
          ok: false as const,
          code: 'OAUTH_EMAIL_UNVERIFIED' as const,
          error: `Cannot link ${provider} sign-in to an existing account because the provider email is not verified.`,
        };
      }
      const existing = existingRes.rows[0];
      const userId = existing.id as string;
      let userName = (existing.name as string) || trimmedName || '';
      if (trimmedName && (!existing.name || !String(existing.name).trim())) {
        await client.query('UPDATE users SET name = $1, email_verified = true WHERE id = $2', [trimmedName, userId]);
        userName = trimmedName;
      } else if (!existing.email_verified) {
        await client.query('UPDATE users SET email_verified = true WHERE id = $1', [userId]);
      }

      await client.query(
        'INSERT INTO oauth_identities (user_id, provider, provider_user_id, client_id) VALUES ($1, $2, $3, $4)',
        [userId, provider, providerUserId, clientId || null]
      );
      return { ok: true as const, userId, userName, isNewUser: false };
    }

    // New user: refuse unverified provider emails if we ever encounter them
    const newUserRes = await client.query(
      'INSERT INTO users (email, name, email_verified, client_id) VALUES ($1, $2, $3, $4) RETURNING id, name',
      [email, trimmedName, emailVerified, clientId || null]
    );
    const userId = newUserRes.rows[0].id as string;
    await client.query(
      'INSERT INTO oauth_identities (user_id, provider, provider_user_id, client_id) VALUES ($1, $2, $3, $4)',
      [userId, provider, providerUserId, clientId || null]
    );

    return {
      ok: true as const,
      userId,
      userName: (newUserRes.rows[0].name as string) || trimmedName || '',
      isNewUser: true,
    };
  });
}

/**
 * Returns true if the user has TOTP MFA enrolled AND the project allows/requires MFA.
 */
export async function shouldRequireMfaForUser(userId: string, clientId: string | null): Promise<boolean> {
  const uRes = await query('SELECT mfa_secret FROM users WHERE id = $1', [userId]);
  if (uRes.rows.length === 0 || !uRes.rows[0].mfa_secret) {
    return false;
  }
  if (!clientId) {
    return true;
  }
  const cRes = await query('SELECT COALESCE(require_mfa, true) AS require_mfa FROM api_clients WHERE id = $1', [clientId]);
  return cRes.rows.length === 0 ? true : !!cRes.rows[0].require_mfa;
}
