import { Resend } from 'resend';
import nodemailer from 'nodemailer';
import { env } from '../config/env';
import { logger } from '../utils/logger';

const resend = new Resend(env.RESEND_API_KEY);
const RESEND_TIMEOUT_MS = 10000;
const SMTP_CONNECTION_TIMEOUT_MS = 5000;
const SMTP_GREETING_TIMEOUT_MS = 5000;
const SMTP_SOCKET_TIMEOUT_MS = 8000;

const CONSUMER_EMAIL_DOMAINS = new Set([
  'gmail.com',
  'googlemail.com',
  'yahoo.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'icloud.com',
]);

function escapeHtml(value: string): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function resolveResendFromAddress(): string {
  const rawFrom = (env.EMAIL_FROM || process.env.EMAIL_FROM || '').trim();
  if (rawFrom) {
    const addrMatch = rawFrom.match(/<([^>]+)>/);
    const addr = (addrMatch ? addrMatch[1] : rawFrom).trim().toLowerCase();
    const domain = addr.includes('@') ? addr.split('@')[1] : '';
    if (domain && !CONSUMER_EMAIL_DOMAINS.has(domain)) {
      return rawFrom;
    }
    logger.warn(
      { domain: domain || '(invalid)' },
      'Ignoring consumer webmail EMAIL_FROM domain for Resend; using onboarding@resend.dev'
    );
  }
  return 'Amygdala <onboarding@resend.dev>';
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

export interface EmailDeliveryResult {
  delivered: boolean;
  provider?: 'resend' | 'smtp';
  error?: string;
}

export async function sendPasswordResetEmail(
  email: string,
  resetToken: string,
  appName?: string
): Promise<EmailDeliveryResult> {
  const baseUrl = env.APP_BASE_URL.replace(/\/$/, '');
  const resetUrl = `${baseUrl}/reset-password?token=${encodeURIComponent(resetToken)}`;
  const displayApp = (appName || 'Amygdala').replace(/[\r\n]/g, ' ').trim() || 'Amygdala';
  const safeEmail = escapeHtml(email);
  const safeApp = escapeHtml(displayApp);
  const safeResetUrl = escapeHtml(resetUrl);
  const safeToken = escapeHtml(resetToken);

  // Plain text fallback (essential for avoiding spam filters)
  const text = `Hello,

We received a request to reset your password for your ${displayApp} account.

To reset your password, visit the following link:
${resetUrl}

Or enter this reset token directly:
${resetToken}

This link and token will expire in 30 minutes.

If you did not request a password reset, you can safely ignore this email. Your password will remain unchanged.

Best regards,
The Amygdala Security Team
${baseUrl}`;

  // Clean, responsive HTML template matching Amygdala obsidian/teal palette
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Reset Your Password</title>
</head>
<body style="margin: 0; padding: 0; background-color: #090b0d; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #e4eeea;">
  <div style="display: none; font-size: 1px; color: #090b0d; line-height: 1px; max-height: 0px; max-width: 0px; opacity: 0; overflow: hidden;">
    Reset your password for ${safeApp}. This single-use link expires in 30 minutes.
  </div>

  <table width="100%" border="0" cellspacing="0" cellpadding="0" style="background-color: #090b0d; padding: 40px 16px;">
    <tr>
      <td align="center">
        <table width="100%" border="0" cellspacing="0" cellpadding="0" style="max-width: 540px; background-color: #121519; border: 1px solid #263033; border-radius: 14px; overflow: hidden;">
          <tr>
            <td style="padding: 28px 32px 20px 32px; border-bottom: 1px solid #1f2729;">
              <span style="font-size: 20px; font-weight: 800; color: #e4eeea; letter-spacing: -0.02em;">Amygdala</span>
              <span style="font-size: 11px; background: #123b36; color: #a9cdb8; border: 1px solid #3e8e7e; padding: 2px 8px; border-radius: 999px; margin-left: 8px; font-weight: 700; text-transform: uppercase;">Security</span>
            </td>
          </tr>

          <tr>
            <td style="padding: 32px;">
              <h1 style="margin: 0 0 14px 0; font-size: 20px; font-weight: 700; color: #e4eeea;">Password Reset Request</h1>
              <p style="margin: 0 0 20px 0; font-size: 14px; line-height: 1.6; color: #98a2a0;">
                We received a request to reset the password for your <strong style="color: #e4eeea;">${safeApp}</strong> account (<strong style="color: #e4eeea;">${safeEmail}</strong>). Click the button below to choose a new password:
              </p>

              <table border="0" cellspacing="0" cellpadding="0" style="margin: 24px 0;">
                <tr>
                  <td align="center" style="border-radius: 10px; background: #2f7a6b;">
                    <a href="${safeResetUrl}" target="_blank" style="font-size: 14px; font-weight: 700; color: #f4f9f7; text-decoration: none; padding: 12px 24px; border-radius: 10px; display: inline-block;">Reset Password &rarr;</a>
                  </td>
                </tr>
              </table>

              <p style="margin: 22px 0 8px 0; font-size: 11.5px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: #7e8a87;">
                Or use this single-use reset token:
              </p>
              <div style="background-color: #090b0d; border: 1px solid #263033; border-radius: 8px; padding: 12px 14px; font-family: 'Courier New', Courier, monospace; font-size: 13px; color: #a9cdb8; word-break: break-all;">
                ${safeToken}
              </div>

              <p style="margin: 22px 0 0 0; font-size: 12px; line-height: 1.6; color: #7e8a87; border-top: 1px solid #1f2729; padding-top: 18px;">
                This link is valid for <strong>30 minutes</strong> and can only be used once.<br>
                If you did not request this password reset, you can safely ignore this email.
              </p>
            </td>
          </tr>

          <tr>
            <td style="padding: 18px 32px; background-color: #0d1013; border-top: 1px solid #1f2729; text-align: center;">
              <p style="margin: 0; font-size: 11px; color: #64706d;">
                &copy; 2026 Amygdala Authentication-as-a-Service. All rights reserved.
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;

  const smtpUser = (env.SMTP_USER || process.env.SMTP_USER || '').trim();
  const smtpPass = (env.SMTP_PASS || process.env.SMTP_PASS || '').trim();
  const subject = `Reset your ${displayApp} password`;

  // 1. Primary: Resend HTTPS API (port 443 — never blocked on Render, responds in <1s).
  //    Never pass a consumer @gmail.com address as `from` because Resend rejects unverified domains.
  let resendErrorMsg: string | undefined;
  if (env.RESEND_API_KEY) {
    try {
      const fromAddress = resolveResendFromAddress();
      const result = await withTimeout(
        resend.emails.send({
          from: fromAddress,
          reply_to: smtpUser || undefined,
          to: email,
          subject,
          text,
          html,
          headers: {
            'Auto-Submitted': 'auto-generated',
          },
        }),
        RESEND_TIMEOUT_MS,
        'Resend API'
      );

      if (result.error) {
        resendErrorMsg = result.error.message || 'Resend API returned an error';
        logger.warn(
          { err: result.error, fromAddress, appName: displayApp },
          'Resend API rejected password reset email; trying SMTP fallback if configured'
        );
      } else {
        logger.info(
          { provider: 'resend', id: result.data?.id, fromAddress, appName: displayApp },
          'Password reset email sent via Resend'
        );
        return { delivered: true, provider: 'resend' };
      }
    } catch (error: any) {
      resendErrorMsg = error?.message || 'Resend API request failed';
      logger.warn(
        { err: error, appName: displayApp },
        'Resend API request failed; trying SMTP fallback if configured'
      );
    }
  } else {
    resendErrorMsg = 'RESEND_API_KEY not configured';
  }

  // 2. Fallback: Gmail SMTP with strict timeouts so blocked SMTP ports (e.g. Render free tier)
  //    fail in ~5s instead of hanging for 120+ seconds.
  if (smtpUser && smtpPass) {
    const transporter = nodemailer.createTransport({
      host: 'smtp.gmail.com',
      port: 465,
      secure: true,
      connectionTimeout: SMTP_CONNECTION_TIMEOUT_MS,
      greetingTimeout: SMTP_GREETING_TIMEOUT_MS,
      socketTimeout: SMTP_SOCKET_TIMEOUT_MS,
      auth: {
        user: smtpUser,
        pass: smtpPass,
      },
    });

    try {
      await withTimeout(
        transporter.sendMail({
          from: `"Amygdala Security" <${smtpUser}>`,
          replyTo: smtpUser,
          to: email,
          subject,
          text,
          html,
          headers: {
            'Auto-Submitted': 'auto-generated',
            'X-Auto-Response-Suppress': 'All',
          },
        }),
        SMTP_SOCKET_TIMEOUT_MS + 2000,
        'Gmail SMTP'
      );

      logger.info({ provider: 'smtp', appName: displayApp }, 'Password reset email delivered via Gmail SMTP');
      return { delivered: true, provider: 'smtp' };
    } catch (smtpErr: any) {
      const smtpMsg = smtpErr?.message || 'Gmail SMTP failed';
      logger.error(
        { err: smtpErr, resendError: resendErrorMsg, appName: displayApp },
        'Password reset email delivery failed on both Resend and Gmail SMTP'
      );
      return { delivered: false, error: smtpMsg };
    } finally {
      try { transporter.close(); } catch {}
    }
  }

  logger.error(
    { resendError: resendErrorMsg, appName: displayApp },
    'Password reset email delivery failed (no SMTP fallback configured)'
  );
  return { delivered: false, error: resendErrorMsg };
}

/**
 * Sends a single-use 6-digit login OTP strictly via email (never logged or returned to clients).
 */
export async function sendLoginOtpEmail(
  email: string,
  otpCode: string,
  appName?: string
): Promise<EmailDeliveryResult> {
  const displayApp = (appName || 'Amygdala').replace(/[\r\n]/g, ' ').trim() || 'Amygdala';
  const safeApp = escapeHtml(displayApp);
  const safeEmail = escapeHtml(email);
  const safeCode = escapeHtml(otpCode);
  const subject = `Your ${displayApp} sign-in code`;

  const text = `Hello,

Use this one-time verification code to finish signing in to your ${displayApp} account:

${otpCode}

This code expires in 5 minutes and can only be used once. Do not share it with anyone.

If you did not try to sign in, please reset your password immediately.

Best regards,
The Amygdala Security Team`;

  const html = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Sign-In Verification Code</title></head>
<body style="margin:0;padding:0;background-color:#090b0d;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#e4eeea;">
  <table width="100%" border="0" cellspacing="0" cellpadding="0" style="background-color:#090b0d;padding:40px 16px;">
    <tr><td align="center">
      <table width="100%" border="0" cellspacing="0" cellpadding="0" style="max-width:480px;background-color:#121519;border:1px solid #263033;border-radius:14px;overflow:hidden;">
        <tr><td style="padding:24px 28px;border-bottom:1px solid #1f2729;">
          <span style="font-size:19px;font-weight:800;color:#e4eeea;">Amygdala</span>
          <span style="font-size:11px;background:#123b36;color:#a9cdb8;border:1px solid #3e8e7e;padding:2px 8px;border-radius:999px;margin-left:8px;font-weight:700;text-transform:uppercase;">Verification</span>
        </td></tr>
        <tr><td style="padding:28px;">
          <h1 style="margin:0 0 12px 0;font-size:19px;color:#e4eeea;">Confirm your sign-in</h1>
          <p style="margin:0 0 20px 0;font-size:13.5px;line-height:1.6;color:#98a2a0;">
            Enter this one-time code to sign in to <strong style="color:#e4eeea;">${safeApp}</strong> (<strong style="color:#e4eeea;">${safeEmail}</strong>):
          </p>
          <div style="background:#090b0d;border:1px solid #3e8e7e;border-radius:10px;padding:18px;text-align:center;font-family:'Courier New',Courier,monospace;font-size:32px;font-weight:800;letter-spacing:8px;color:#e4eeea;">
            ${safeCode}
          </div>
          <p style="margin:20px 0 0 0;font-size:12px;line-height:1.5;color:#7e8a87;">
            Expires in <strong>5 minutes</strong>. Single-use only. If you did not attempt to sign in, ignore this email and change your password.
          </p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>`;

  const smtpUser = (env.SMTP_USER || process.env.SMTP_USER || '').trim();
  const smtpPass = (env.SMTP_PASS || process.env.SMTP_PASS || '').trim();
  let resendErrorMsg: string | undefined;

  if (env.RESEND_API_KEY) {
    try {
      const fromAddress = resolveResendFromAddress();
      const result = await withTimeout(
        resend.emails.send({
          from: fromAddress,
          reply_to: smtpUser || undefined,
          to: email,
          subject,
          text,
          html,
          headers: { 'Auto-Submitted': 'auto-generated' },
        }),
        RESEND_TIMEOUT_MS,
        'Resend API'
      );
      if (result.error) {
        resendErrorMsg = result.error.message || 'Resend API rejected OTP email';
        logger.warn({ err: result.error, fromAddress }, 'Resend API rejected login OTP email');
      } else {
        logger.info({ provider: 'resend', id: result.data?.id }, 'Login OTP email sent via Resend');
        return { delivered: true, provider: 'resend' };
      }
    } catch (err: any) {
      resendErrorMsg = err?.message || 'Resend API failed';
      logger.warn({ err }, 'Resend API error sending login OTP email');
    }
  }

  if (smtpUser && smtpPass) {
    const transporter = nodemailer.createTransport({
      host: 'smtp.gmail.com',
      port: 465,
      secure: true,
      connectionTimeout: SMTP_CONNECTION_TIMEOUT_MS,
      greetingTimeout: SMTP_GREETING_TIMEOUT_MS,
      socketTimeout: SMTP_SOCKET_TIMEOUT_MS,
      auth: { user: smtpUser, pass: smtpPass },
    });
    try {
      await withTimeout(
        transporter.sendMail({
          from: `"Amygdala Security" <${smtpUser}>`,
          replyTo: smtpUser,
          to: email,
          subject,
          text,
          html,
          headers: { 'Auto-Submitted': 'auto-generated', 'X-Auto-Response-Suppress': 'All' },
        }),
        SMTP_SOCKET_TIMEOUT_MS + 2000,
        'Gmail SMTP'
      );
      logger.info({ provider: 'smtp' }, 'Login OTP email sent via Gmail SMTP');
      return { delivered: true, provider: 'smtp' };
    } catch (smtpErr: any) {
      logger.error({ err: smtpErr, resendError: resendErrorMsg }, 'Login OTP delivery failed on both Resend and SMTP');
      return { delivered: false, error: smtpErr?.message || 'SMTP failed' };
    } finally {
      try { transporter.close(); } catch {}
    }
  }

  return { delivered: false, error: resendErrorMsg || 'No email provider configured' };
}
