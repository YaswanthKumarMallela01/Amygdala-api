import { Router } from 'express';

import signupRouter from './signup';
import loginRouter from './login';
import refreshRouter from './refresh';
import logoutRouter from './logout';
import forgotPasswordRouter from './forgot-password';
import resetPasswordRouter from './reset-password';
import meRouter from './me';
import jwksRouter from './jwks';
import mfaEnrollRouter from './mfa/enroll';
import mfaVerifyRouter from './mfa/verify';
import googleOAuthRouter from './oauth/google';
import githubOAuthRouter from './oauth/github';
import keysRouter from './keys';
import projectsRouter from './projects';
import adminRouter from './admin';
import otpRouter from './otp';
import passkeyRouter from './passkey';
import agentsRouter from './agents';
import { createRateLimiter } from '../../../middleware/rate-limit';

const router = Router();

// Dedicated tighter rate limit on sensitive credential / MFA / reset routes
const authEndpointLimiter = createRateLimiter(15 * 60 * 1000, 20, 'rl:auth:');

router.use('/signup', authEndpointLimiter, signupRouter);
router.use('/login', authEndpointLimiter, loginRouter);
router.use('/refresh', refreshRouter);
router.use('/logout', logoutRouter);
router.use('/forgot-password', authEndpointLimiter, forgotPasswordRouter);
router.use('/reset-password', authEndpointLimiter, resetPasswordRouter);
router.use('/me', meRouter);
router.use('/keys', keysRouter);
router.use('/projects', projectsRouter);
router.use('/admin', adminRouter);
router.use('/otp', authEndpointLimiter, otpRouter);
router.use('/passkey', authEndpointLimiter, passkeyRouter);
router.use('/agents', agentsRouter);
router.use('/.well-known/jwks.json', jwksRouter);
router.use('/mfa/enroll', mfaEnrollRouter);
router.use('/mfa/verify', authEndpointLimiter, mfaVerifyRouter);
router.use('/oauth/google', googleOAuthRouter);
router.use('/oauth/github', githubOAuthRouter);

export default router;
