import { Router } from 'express';
import { env } from '../../../../config/env';
import { buildGoogleAuthURL, exchangeGoogleCode } from '../../../../services/oauth/google.service';
import { resolveOrCreateOAuthUser, shouldRequireMfaForUser } from '../../../../services/oauth/account-link.service';
import { storeOAuthState, consumeOAuthState } from '../../../../services/redis.service';
import { generateState, generateCodeVerifier, generateCodeChallenge } from '../../../../utils/crypto';
import { isRedirectOriginAllowed, shouldAllowDevLocalhost } from '../../../../utils/origins';
import { signAccessToken, signMfaChallengeToken } from '../../../../services/jwt.service';
import { createRefreshToken } from '../../../../services/token.service';
import { logger } from '../../../../utils/logger';
import { isDbUnavailableError } from '../../../../middleware/api-key';
import { getUserOrEmailBlockStatus, sendBlockedOAuthRedirect } from '../../../../services/block.service';
import { getClientSessionTtlMinutes, createTenantLoginSession } from '../../../../services/session-policy.service';
import { getOAuthProfileGapHash } from '../../../../services/custom-fields.service';
import { setRefreshCookie, setConsoleSessionCookie } from '../../../../utils/cookies';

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

    if (redirectUri) {
      const allowed = req.apiClient?.allowed_origins || [];
      const isAllowed = isRedirectOriginAllowed(redirectUri, allowed, {
        appOrigin: env.APP_BASE_URL,
        allowDevLocalhost: shouldAllowDevLocalhost(),
      });
      if (!isAllowed) {
        return res.status(403).json({
          error: 'Redirect URI origin is not allowed for this API key.',
          code: 'REDIRECT_URI_NOT_ALLOWED',
        });
      }
    }

    await storeOAuthState(state, { codeVerifier, clientId, redirectUri });
    return res.redirect(buildGoogleAuthURL(state, codeChallenge));
  } catch (err) {
    logger.error({ err }, 'Google OAuth initiate error');
    return sendOAuthError(req, res, err, 'Unable to initiate Google sign-in. Please try again.');
  }
});

router.get('/callback', async (req, res) => {
  try {
    const { code, state, error } = req.query;
    if (error) return res.status(400).json({ error: String(error) });
    if (!code || !state) return res.status(400).json({ error: 'Missing code or state' });

    // Atomic single-use state consumption
    const stateData = await consumeOAuthState(String(state));
    if (!stateData || !stateData.codeVerifier) {
      return res.status(400).json({ error: 'Invalid or expired state' });
    }

    const { codeVerifier, clientId, redirectUri } = stateData;
    const profile = await exchangeGoogleCode(String(code), codeVerifier);

    const emailBlock = await getUserOrEmailBlockStatus({ email: profile.email, clientId: clientId || null });
    if (emailBlock.blocked) {
      return sendBlockedOAuthRedirect(res, redirectUri, emailBlock.reason);
    }

    const resolved = await resolveOrCreateOAuthUser({
      provider: 'google',
      providerUserId: profile.sub,
      email: profile.email,
      emailVerified: profile.emailVerified,
      name: profile.name || null,
      clientId: clientId || null,
    });
    if (!resolved.ok) {
      const target = (redirectUri || `${env.APP_BASE_URL.replace(/\/$/, '')}/`).trim();
      const sep = target.includes('#') ? '&' : '#';
      return res.redirect(`${target}${sep}auth_error=${encodeURIComponent(resolved.error)}&error_code=${resolved.code}`);
    }

    const { userId, userName } = resolved;
    const userBlock = await getUserOrEmailBlockStatus({ userId, email: profile.email, clientId: clientId || null });
    if (userBlock.blocked) {
      return sendBlockedOAuthRedirect(res, redirectUri, userBlock.reason);
    }

    // Enforce MFA on OAuth login if user has MFA enrolled and project allows MFA
    const mfaRequired = await shouldRequireMfaForUser(userId, clientId || null);
    if (mfaRequired) {
      const { mfaToken, expiresAt } = signMfaChallengeToken(userId, clientId || null);
      const target = redirectUri || `${env.APP_BASE_URL.replace(/\/$/, '')}/`;
      const sep = target.includes('#') ? '&' : '#';
      return res.redirect(
        `${target}${sep}mfa_required=true&mfa_token=${encodeURIComponent(mfaToken)}&expires_at=${encodeURIComponent(expiresAt)}`
      );
    }

    const deviceInfo = req.header('user-agent') || 'OAuth (Google)';
    const ttlMinutes = await getClientSessionTtlMinutes(clientId || null);
    const { rawToken, familyId } = await createRefreshToken(userId, deviceInfo, ttlMinutes);
    const accessToken = signAccessToken(
      { sub: userId, email: profile.email, name: userName, mfa_verified: true, sid: familyId, clientId: clientId || null },
      ttlMinutes * 60
    );

    await createTenantLoginSession({
      clientId: clientId || null,
      userId,
      userEmail: profile.email,
      userName: userName || null,
      ipAddress: req.ip || null,
      deviceInfo,
      familyId,
      ttlMinutes,
    });

    setRefreshCookie(req, res, rawToken);
    if (!clientId) {
      setConsoleSessionCookie(req, res, accessToken);
    }

    const targetRedirect = redirectUri || `${env.APP_BASE_URL}/auth/callback`;
    const separator = targetRedirect.includes('#') ? '&' : '#';
    const gapHash = await getOAuthProfileGapHash(clientId || null, userId);
    return res.redirect(`${targetRedirect}${separator}access_token=${encodeURIComponent(accessToken)}&refresh_token=${encodeURIComponent(rawToken)}${gapHash}`);
  } catch (err) {
    logger.error({ err }, 'Google OAuth callback error');
    return sendOAuthError(req, res, err, 'Google sign-in failed. Please try again.');
  }
});

export default router;
