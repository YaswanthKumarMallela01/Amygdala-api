import { Router } from 'express';
import { env } from '../../../../config/env';
import { buildGoogleAuthURL, exchangeGoogleCode } from '../../../../services/oauth/google.service';
import { storeOAuthState, getOAuthState, deleteOAuthState } from '../../../../services/redis.service';
import { generateState, generateCodeVerifier, generateCodeChallenge } from '../../../../utils/crypto';
import { signAccessToken } from '../../../../services/jwt.service';
import { createRefreshToken } from '../../../../services/token.service';
import { query } from '../../../../db/client';
import { logger } from '../../../../utils/logger';
import { isDbUnavailableError } from '../../../../middleware/api-key';
import { getUserOrEmailBlockStatus, sendBlockedOAuthRedirect } from '../../../../services/block.service';
import { getClientSessionTtlMinutes, createTenantLoginSession } from '../../../../services/session-policy.service';
import { getOAuthProfileGapHash } from '../../../../services/custom-fields.service';

const router = Router();

function sendOAuthError(req: any, res: any, err: any, fallbackMessage: string) {
  const dbDown = isDbUnavailableError(err);
  const message = dbDown
    ? 'Authentication database is temporarily unavailable. Please try again later.'
    : fallbackMessage;
  const accept = req.header('accept') || '';
  if (accept.includes('text/html')) {
    return res.redirect(`${env.APP_BASE_URL.replace(/\/$/, '')}/#auth_error=${encodeURIComponent(message)}`);
  }
  return res.status(dbDown ? 503 : 500).json({ error: message });
}

router.get('/', async (req, res) => {
  try {
    const state = generateState();
    const codeVerifier = generateCodeVerifier();
    const codeChallenge = generateCodeChallenge(codeVerifier);
    
    const clientId = req.apiClient?.id || null;
    const redirectUri = (req.query.redirect_uri as string) || (req.query.redirectUri as string) || null;

    // If client specified a custom redirect_uri, validate against apiClient allowed_origins
    if (redirectUri && req.apiClient) {
      const allowed = req.apiClient.allowed_origins || [];
      const isWildcard = allowed.includes('*');
      let origin = '';
      try {
        origin = new URL(redirectUri).origin;
      } catch {
        return res.status(400).json({ error: 'Invalid redirect_uri format' });
      }

      const isAllowed = isWildcard || 
        allowed.includes(origin) || 
        origin.includes('localhost') || 
        origin.includes('127.0.0.1') || 
        origin.includes('onrender.com');

      if (!isAllowed) {
        return res.status(403).json({ 
          error: `Redirect URI origin '${origin}' is not allowed by this API key. Allowed origins: ${allowed.join(', ')}` 
        });
      }
    }

    await storeOAuthState(state, {
      codeVerifier,
      clientId,
      redirectUri
    });
    
    const url = buildGoogleAuthURL(state, codeChallenge);
    res.redirect(url);
  } catch (err) {
    logger.error({ err }, 'Google OAuth initiate error');
    return sendOAuthError(req, res, err, 'Unable to initiate Google sign-in. Please try again.');
  }
});

router.get('/callback', async (req, res) => {
  try {
    const { code, state, error } = req.query;
    
    if (error) {
      return res.status(400).json({ error: String(error) });
    }
    
    if (!code || !state) {
      return res.status(400).json({ error: 'Missing code or state' });
    }
    
    const stateData = await getOAuthState(String(state));
    if (!stateData || !stateData.codeVerifier) {
      return res.status(400).json({ error: 'Invalid or expired state' });
    }
    
    await deleteOAuthState(String(state));

    const { codeVerifier, clientId, redirectUri } = stateData;
    
    const profile = await exchangeGoogleCode(String(code), codeVerifier);

    // Block check BEFORE creating or issuing tokens for Google sign-in
    const emailBlock = await getUserOrEmailBlockStatus({ email: profile.email, clientId: clientId || null });
    if (emailBlock.blocked) {
      return sendBlockedOAuthRedirect(res, redirectUri, emailBlock.reason);
    }
    
    let userId: string;
    
    // Check existing oauth identity scoped by client_id
    let identityQuery = 'SELECT user_id FROM oauth_identities WHERE provider = $1 AND provider_user_id = $2 AND client_id IS NULL';
    let identityParams: any[] = ['google', profile.sub];
    if (clientId) {
      identityQuery = 'SELECT user_id FROM oauth_identities WHERE provider = $1 AND provider_user_id = $2 AND client_id = $3';
      identityParams = ['google', profile.sub, clientId];
    }

    const { rows: existingIdentity } = await query(identityQuery, identityParams);
    
    let userName = profile.name || '';
    
    if (existingIdentity.length > 0) {
      userId = existingIdentity[0].user_id;
      if (profile.name) {
        await query("UPDATE users SET name = COALESCE(NULLIF(TRIM(name), ''), $1) WHERE id = $2", [profile.name, userId]);
      }
      const uRes = await query('SELECT name FROM users WHERE id = $1', [userId]);
      if (uRes.rows[0]?.name) userName = uRes.rows[0].name;
    } else {
      // Check if user with this email exists in this tenant pool
      let userQuery = 'SELECT id, name FROM users WHERE LOWER(email) = LOWER($1) AND client_id IS NULL';
      let userParams: any[] = [profile.email];
      if (clientId) {
        userQuery = 'SELECT id, name FROM users WHERE LOWER(email) = LOWER($1) AND client_id = $2';
        userParams = [profile.email, clientId];
      }

      const { rows: existingUser } = await query(userQuery, userParams);
      
      if (existingUser.length > 0) {
        userId = existingUser[0].id;
        if (profile.name && (!existingUser[0].name || !String(existingUser[0].name).trim())) {
          await query('UPDATE users SET name = $1 WHERE id = $2', [profile.name, userId]);
        } else if (existingUser[0].name) {
          userName = existingUser[0].name;
        }
      } else {
        const { rows: newUser } = await query(
          'INSERT INTO users (email, name, email_verified, client_id) VALUES ($1, $2, true, $3) RETURNING id, name',
          [profile.email, profile.name || null, clientId || null]
        );
        userId = newUser[0].id;
        if (newUser[0].name) userName = newUser[0].name;
      }
      
      await query(
        'INSERT INTO oauth_identities (user_id, provider, provider_user_id, client_id) VALUES ($1, $2, $3, $4)',
        [userId, 'google', profile.sub, clientId || null]
      );
    }

    const userBlock = await getUserOrEmailBlockStatus({ userId, email: profile.email, clientId: clientId || null });
    if (userBlock.blocked) {
      return sendBlockedOAuthRedirect(res, redirectUri, userBlock.reason);
    }

    const deviceInfo = req.header('user-agent') || 'OAuth (Google)';
    const ttlMinutes = await getClientSessionTtlMinutes(clientId || null);
    const { rawToken, familyId } = await createRefreshToken(userId, deviceInfo, ttlMinutes);
    const accessToken = signAccessToken(
      { sub: userId, email: profile.email, name: userName, mfa_verified: true, sid: familyId, clientId: clientId || null },
      ttlMinutes * 60
    );

    // Record login session for both tenant apps and Amygdala platform (client_id IS NULL)
    const ip = req.ip || req.connection?.remoteAddress || null;
    await createTenantLoginSession({
      clientId: clientId || null,
      userId,
      userEmail: profile.email,
      userName: userName || null,
      ipAddress: ip,
      deviceInfo,
      familyId,
      ttlMinutes,
    });
    
    // Redirect back to client's redirect_uri or Amygdala internal callback
    const targetRedirect = redirectUri || `${env.APP_BASE_URL}/auth/callback`;
    const separator = targetRedirect.includes('#') ? '&' : '#';
    const gapHash = await getOAuthProfileGapHash(clientId || null, userId);
    res.redirect(`${targetRedirect}${separator}access_token=${encodeURIComponent(accessToken)}&refresh_token=${encodeURIComponent(rawToken)}${gapHash}`);
  } catch (err) {
    logger.error({ err }, 'Google OAuth callback error');
    return sendOAuthError(req, res, err, 'Google sign-in failed. Please try again.');
  }
});

export default router;
