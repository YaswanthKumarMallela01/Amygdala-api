import { env } from '../../config/env';
import { logger } from '../../utils/logger';

export function buildGoogleAuthURL(state: string, codeChallenge: string): string {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: env.GOOGLE_CLIENT_ID,
    redirect_uri: env.GOOGLE_REDIRECT_URI,
    scope: 'openid email profile',
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    access_type: 'offline'
  });
  return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
}

export function parseAndValidateGoogleIdToken(
  idToken: string,
  expectedClientId: string,
  nowSec: number = Math.floor(Date.now() / 1000)
): { sub: string; email: string; emailVerified: boolean; name: string } {
  const parts = String(idToken || '').split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid ID token');
  }
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  const validIssuer = payload.iss === 'https://accounts.google.com' || payload.iss === 'accounts.google.com';
  if (!validIssuer) {
    throw new Error('Invalid Google ID token issuer');
  }
  if (payload.aud !== expectedClientId) {
    throw new Error('Invalid Google ID token audience');
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('Expired Google ID token');
  }
  if (!payload.sub || !payload.email) {
    throw new Error('Google ID token missing required sub or email claim');
  }
  return {
    sub: payload.sub,
    email: payload.email,
    emailVerified: payload.email_verified === true,
    name: payload.name || '',
  };
}

export async function exchangeGoogleCode(code: string, codeVerifier: string): Promise<{ sub: string; email: string; emailVerified: boolean; name: string }> {
  try {
    const response = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        redirect_uri: env.GOOGLE_REDIRECT_URI,
        code_verifier: codeVerifier
      })
    });

    if (!response.ok) {
      throw new Error(`Google token exchange failed: ${response.statusText}`);
    }

    const data = await response.json();
    return parseAndValidateGoogleIdToken(data.id_token, env.GOOGLE_CLIENT_ID);
  } catch (error) {
    logger.error({ err: error }, 'Google OAuth exchange error');
    throw error;
  }
}
