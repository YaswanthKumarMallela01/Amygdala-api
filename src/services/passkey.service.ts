import crypto from 'node:crypto';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
  type AuthenticationResponseJSON,
} from '@simplewebauthn/server';
import { query } from '../db/client';
import { env } from '../config/env';
import { hashToken } from '../utils/crypto';

export const PASSKEY_CHALLENGE_TTL_SECONDS = 5 * 60; // 5 minutes
export const PASSKEY_HANDOFF_TTL_SECONDS = 60; // 60 seconds

export function getWebAuthnConfig(): { rpID: string; rpName: string; expectedOrigin: string } {
  const base = env.APP_BASE_URL.replace(/\/$/, '');
  const parsed = new URL(base);
  return {
    rpID: parsed.hostname,
    rpName: 'Amygdala',
    expectedOrigin: parsed.origin,
  };
}

export async function createRegistrationChallengeOptions(params: {
  userId: string;
  userEmail: string;
  userName?: string | null;
  clientId: string | null;
  projectName?: string;
}) {
  const { rpID, rpName, expectedOrigin } = getWebAuthnConfig();
  const existing = params.clientId
    ? await query(
        'SELECT credential_id, transports FROM webauthn_credentials WHERE user_id = $1 AND client_id = $2',
        [params.userId, params.clientId]
      )
    : await query(
        'SELECT credential_id, transports FROM webauthn_credentials WHERE user_id = $1 AND client_id IS NULL',
        [params.userId]
      );

  const options = await generateRegistrationOptions({
    rpName: params.projectName ? `${params.projectName} (via ${rpName})` : rpName,
    rpID,
    userID: new Uint8Array(Buffer.from(params.userId, 'utf8')),
    userName: params.userEmail,
    userDisplayName: params.userName || params.userEmail,
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred',
    },
    excludeCredentials: existing.rows.map((r: any) => ({
      id: r.credential_id,
      transports: Array.isArray(r.transports) ? (r.transports as AuthenticatorTransport[]) : undefined,
    })),
  });

  const expiresAt = new Date(Date.now() + PASSKEY_CHALLENGE_TTL_SECONDS * 1000);
  const inserted = await query(
    `INSERT INTO webauthn_challenges (challenge, purpose, user_id, client_id, rp_id, origin, expires_at)
     VALUES ($1, 'register', $2, $3, $4, $5, $6)
     RETURNING id`,
    [options.challenge, params.userId, params.clientId || null, rpID, expectedOrigin, expiresAt]
  );

  return {
    challengeId: inserted.rows[0].id as string,
    expiresAt: expiresAt.toISOString(),
    options,
  };
}

export async function consumeChallengeAtomically(params: {
  challengeId: string;
  purpose: 'register' | 'authenticate';
  clientId: string | null;
  userId?: string | null;
}) {
  const scopeClause = params.clientId ? 'client_id = $3' : 'client_id IS NULL';
  const queryParams: any[] = [params.challengeId, params.purpose];
  if (params.clientId) queryParams.push(params.clientId);
  let userClause = '';
  if (params.userId) {
    queryParams.push(params.userId);
    userClause = ` AND user_id = $${queryParams.length}`;
  }

  const res = await query(
    `UPDATE webauthn_challenges
     SET used_at = now()
     WHERE id = $1
       AND purpose = $2
       AND ${scopeClause}${userClause}
       AND used_at IS NULL
       AND expires_at > now()
     RETURNING id, challenge, rp_id, origin, user_id, client_id`,
    queryParams
  );
  return res.rows[0] || null;
}

export async function verifyAndSaveRegistration(params: {
  challengeId: string;
  userId: string;
  clientId: string | null;
  response: RegistrationResponseJSON;
  friendlyName?: string;
}) {
  const chal = await consumeChallengeAtomically({
    challengeId: params.challengeId,
    purpose: 'register',
    clientId: params.clientId,
    userId: params.userId,
  });
  if (!chal) {
    return { ok: false as const, status: 400, code: 'PASSKEY_CHALLENGE_INVALID', error: 'Passkey challenge expired or already used.' };
  }

  const verification = await verifyRegistrationResponse({
    response: params.response,
    expectedChallenge: chal.challenge,
    expectedOrigin: chal.origin,
    expectedRPID: chal.rp_id,
    requireUserVerification: false,
  });

  if (!verification.verified || !verification.registrationInfo) {
    return { ok: false as const, status: 400, code: 'PASSKEY_VERIFY_FAILED', error: 'Passkey registration verification failed.' };
  }

  const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
  const publicKeyB64 = Buffer.from(credential.publicKey).toString('base64url');
  const transports = Array.isArray(params.response?.response?.transports)
    ? params.response.response.transports
    : [];

  const inserted = await query(
    `INSERT INTO webauthn_credentials
       (user_id, client_id, credential_id, public_key, counter, transports, device_type, backed_up, friendly_name)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
     RETURNING id, credential_id, device_type, backed_up, friendly_name, created_at`,
    [
      params.userId,
      params.clientId || null,
      credential.id,
      publicKeyB64,
      credential.counter,
      transports,
      credentialDeviceType || null,
      Boolean(credentialBackedUp),
      params.friendlyName?.trim().slice(0, 80) || null,
    ]
  );

  return { ok: true as const, credential: inserted.rows[0] };
}

export async function createAuthenticationChallengeOptions(params: {
  clientId: string | null;
  email?: string;
}) {
  const { rpID, expectedOrigin } = getWebAuthnConfig();
  let allowCredentials: Array<{ id: string; transports?: AuthenticatorTransport[] }> | undefined;
  let userId: string | null = null;

  if (params.email) {
    const uRes = params.clientId
      ? await query('SELECT id FROM users WHERE LOWER(email) = LOWER($1) AND client_id = $2 LIMIT 1', [params.email, params.clientId])
      : await query('SELECT id FROM users WHERE LOWER(email) = LOWER($1) AND client_id IS NULL LIMIT 1', [params.email]);
    if (uRes.rows.length > 0) {
      userId = uRes.rows[0].id;
      const cRes = params.clientId
        ? await query('SELECT credential_id, transports FROM webauthn_credentials WHERE user_id = $1 AND client_id = $2', [userId, params.clientId])
        : await query('SELECT credential_id, transports FROM webauthn_credentials WHERE user_id = $1 AND client_id IS NULL', [userId]);
      allowCredentials = cRes.rows.map((r: any) => ({
        id: r.credential_id,
        transports: Array.isArray(r.transports) ? (r.transports as AuthenticatorTransport[]) : undefined,
      }));
    } else {
      allowCredentials = [];
    }
  }

  const options = await generateAuthenticationOptions({
    rpID,
    userVerification: 'preferred',
    allowCredentials,
  });

  const expiresAt = new Date(Date.now() + PASSKEY_CHALLENGE_TTL_SECONDS * 1000);
  const inserted = await query(
    `INSERT INTO webauthn_challenges (challenge, purpose, user_id, client_id, rp_id, origin, expires_at)
     VALUES ($1, 'authenticate', $2, $3, $4, $5, $6)
     RETURNING id`,
    [options.challenge, userId, params.clientId || null, rpID, expectedOrigin, expiresAt]
  );

  return {
    challengeId: inserted.rows[0].id as string,
    expiresAt: expiresAt.toISOString(),
    options,
  };
}

export async function verifyPasskeyAuthentication(params: {
  challengeId: string;
  clientId: string | null;
  response: AuthenticationResponseJSON;
}) {
  const chal = await consumeChallengeAtomically({
    challengeId: params.challengeId,
    purpose: 'authenticate',
    clientId: params.clientId,
  });
  if (!chal) {
    return { ok: false as const, status: 400, code: 'PASSKEY_CHALLENGE_INVALID', error: 'Passkey challenge expired or already used.' };
  }

  const credId = params.response?.id;
  if (!credId) {
    return { ok: false as const, status: 400, code: 'PASSKEY_VERIFY_FAILED', error: 'Missing passkey credential ID.' };
  }

  // Strictly scope credential lookup to the calling project's client_id
  const credRes = params.clientId
    ? await query(
        `SELECT wc.id, wc.user_id, wc.client_id, wc.credential_id, wc.public_key, wc.counter, wc.transports,
                u.email, u.name
         FROM webauthn_credentials wc
         JOIN users u ON u.id = wc.user_id
         WHERE wc.credential_id = $1 AND wc.client_id = $2
         LIMIT 1`,
        [credId, params.clientId]
      )
    : await query(
        `SELECT wc.id, wc.user_id, wc.client_id, wc.credential_id, wc.public_key, wc.counter, wc.transports,
                u.email, u.name
         FROM webauthn_credentials wc
         JOIN users u ON u.id = wc.user_id
         WHERE wc.credential_id = $1 AND wc.client_id IS NULL
         LIMIT 1`,
        [credId]
      );

  if (credRes.rows.length === 0) {
    return { ok: false as const, status: 401, code: 'PASSKEY_NOT_FOUND', error: 'Passkey not found for this project.' };
  }
  const cred = credRes.rows[0];

  const verification = await verifyAuthenticationResponse({
    response: params.response,
    expectedChallenge: chal.challenge,
    expectedOrigin: chal.origin,
    expectedRPID: chal.rp_id,
    credential: {
      id: cred.credential_id,
      publicKey: new Uint8Array(Buffer.from(cred.public_key, 'base64url')),
      counter: Number(cred.counter) || 0,
      transports: Array.isArray(cred.transports) ? (cred.transports as AuthenticatorTransport[]) : undefined,
    },
    requireUserVerification: false,
  });

  if (!verification.verified) {
    return { ok: false as const, status: 401, code: 'PASSKEY_VERIFY_FAILED', error: 'Passkey verification failed.' };
  }

  await query(
    'UPDATE webauthn_credentials SET counter = $1, last_used_at = now() WHERE id = $2',
    [verification.authenticationInfo.newCounter, cred.id]
  );

  return {
    ok: true as const,
    user: { id: cred.user_id as string, email: cred.email as string, name: (cred.name as string) || null },
    credentialRowId: cred.id as string,
  };
}

export async function createPasskeyHandoffCode(userId: string, clientId: string | null): Promise<{ code: string; expiresAt: string }> {
  const code = crypto.randomBytes(32).toString('base64url');
  const codeHash = hashToken(code);
  const expiresAt = new Date(Date.now() + PASSKEY_HANDOFF_TTL_SECONDS * 1000);
  await query(
    `INSERT INTO webauthn_auth_codes (code_hash, user_id, client_id, expires_at)
     VALUES ($1, $2, $3, $4)`,
    [codeHash, userId, clientId || null, expiresAt]
  );
  return { code, expiresAt: expiresAt.toISOString() };
}

export async function consumePasskeyHandoffCode(code: string, clientId: string | null) {
  const codeHash = hashToken(code);
  const res = clientId
    ? await query(
        `UPDATE webauthn_auth_codes
         SET used_at = now()
         WHERE code_hash = $1 AND client_id = $2 AND used_at IS NULL AND expires_at > now()
         RETURNING user_id, client_id`,
        [codeHash, clientId]
      )
    : await query(
        `UPDATE webauthn_auth_codes
         SET used_at = now()
         WHERE code_hash = $1 AND client_id IS NULL AND used_at IS NULL AND expires_at > now()
         RETURNING user_id, client_id`,
        [codeHash]
      );
  return res.rows[0] || null;
}
