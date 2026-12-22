import { Resend } from 'resend';
import nodemailer from 'nodemailer';
import { env } from '../config/env';
import { logger } from '../utils/logger';

const resend = new Resend(env.RESEND_API_KEY);
const RESEND_TIMEOUT_MS = 10000;
const HTTPS_RELAY_TIMEOUT_MS = 12000;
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

function extractBareEmail(raw: string): string {
  const m = raw.match(/<([^>]+)>/);
  return (m ? m[1] : raw).trim();
}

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
    const addr = extractBareEmail(rawFrom).toLowerCase();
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

function resolveSenderEmail(fallbackUser: string): string {
  const rawFrom = (env.EMAIL_FROM || process.env.EMAIL_FROM || '').trim();
  if (rawFrom) {
    const addr = extractBareEmail(rawFrom);
    if (addr.includes('@')) return addr;
  }
  if (fallbackUser && fallbackUser.includes('@')) return fallbackUser;
  return 'amygdala.auth@gmail.com';
}

function isSmtpNetworkBlockError(errMsg: string): boolean {
  return /timed?\s*out|etimedout|enetunreach|econnrefused|ehostunreach|socket close/i.test(errMsg);
}

function sanitizeProviderError(msg: string | undefined, secrets: string[]): string {
  if (!msg) return 'Unknown error';
  let out = String(msg).replace(/\s+/g, ' ').trim().slice(0, 220);
  for (const s of secrets) {
    if (s && s.length >= 6) {
      out = out.split(s).join('[REDACTED]');
    }
  }
  return out;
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
  provider?: 'gmail_webapp' | 'brevo' | 'smtp' | 'resend';
  error?: string;
}

/**
 * Shared delivery pipeline (prioritizing HTTPS port 443 relays so free hosts
 * like Render Free that block outbound SMTP ports 25/465/587 still deliver reliably):
 * 1) Google Apps Script Web App HTTPS relay (GMAIL_WEBAPP_URL + optional GMAIL_WEBAPP_SECRET):
 *    Sends directly from amygdala.auth@gmail.com over HTTPS port 443 with no custom domain.
 * 2) Brevo Transactional Email API (BREVO_API_KEY) over HTTPS port 443:
 *    Supports single-sender verified amygdala.auth@gmail.com without a custom domain.
 * 3) Gmail SMTP (smtp.gmail.com:465 SSL, then 587 STARTTLS) when outbound SMTP is open.
 * 4) Resend HTTPS API (port 443) using a verified domain or onboarding@resend.dev fallback.
 */
async function deliverEmail(params: {
  to: string;
  subject: string;
  text: string;
  html: string;
  kind: string;
  appName?: string;
}): Promise<EmailDeliveryResult> {
  const { to, subject, text, html, kind, appName } = params;
  const smtpUser = (env.SMTP_USER || process.env.SMTP_USER || '').trim();
  const smtpPass = (env.SMTP_PASS || process.env.SMTP_PASS || '').trim();
  const gmailWebAppUrl = (env.GMAIL_WEBAPP_URL || process.env.GMAIL_WEBAPP_URL || '').trim();
  const gmailWebAppSecret = (env.GMAIL_WEBAPP_SECRET || process.env.GMAIL_WEBAPP_SECRET || '').trim();
  const brevoApiKey = (env.BREVO_API_KEY || process.env.BREVO_API_KEY || '').trim();
  const senderEmail = resolveSenderEmail(smtpUser);
  const secretsToScrub = [smtpPass, gmailWebAppSecret, brevoApiKey, env.RESEND_API_KEY];
  const errors: string[] = [];

  // 1) Primary HTTPS Relay: Google Apps Script Web App under amygdala.auth@gmail.com
  if (gmailWebAppUrl) {
    if (!gmailWebAppUrl.startsWith('https://')) {
      errors.push('GMAIL_WEBAPP_URL must start with https://');
    } else {
      try {
        const res = await fetch(gmailWebAppUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          redirect: 'follow',
          signal: AbortSignal.timeout(HTTPS_RELAY_TIMEOUT_MS),
          body: JSON.stringify({
            secret: gmailWebAppSecret || undefined,
            to,
            from: senderEmail,
            name: 'Amygdala Security',
            subject,
            text,
            html,
          }),
        });
        const rawBody = await res.text();
        let parsed: any = null;
        try { parsed = JSON.parse(rawBody); } catch {}
        const explicitFailure = parsed && (parsed.ok === false || parsed.error);
        if (res.ok && !explicitFailure) {
          logger.info({ provider: 'gmail_webapp', kind, from: senderEmail, appName }, `${kind} email delivered via Gmail HTTPS Web App`);
          return { delivered: true, provider: 'gmail_webapp' };
        }
        const msg = sanitizeProviderError(parsed?.error || `HTTP ${res.status}`, secretsToScrub);
        errors.push(`Gmail Web App: ${msg}`);
        logger.warn({ status: res.status, kind, err: msg }, `Gmail HTTPS Web App failed for ${kind}; trying next provider`);
      } catch (err: any) {
        const msg = sanitizeProviderError(err?.message || 'Gmail Web App request failed', secretsToScrub);
        errors.push(`Gmail Web App: ${msg}`);
        logger.warn({ kind, err: msg }, `Gmail HTTPS Web App error for ${kind}; trying next provider`);
      }
    }
  }

  // 2) Secondary HTTPS Relay: Brevo API (port 443, supports verified Gmail single-sender)
  if (brevoApiKey) {
    try {
      const payload: Record<string, any> = {
        sender: { name: 'Amygdala Security', email: senderEmail },
        to: [{ email: to }],
        subject,
        textContent: text,
        htmlContent: html,
        headers: {
          'Auto-Submitted': 'auto-generated',
          'X-Auto-Response-Suppress': 'All',
        },
      };
      if (smtpUser) {
        payload.replyTo = { email: smtpUser, name: 'Amygdala Security' };
      }
      const res = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'api-key': brevoApiKey,
        },
        signal: AbortSignal.timeout(HTTPS_RELAY_TIMEOUT_MS),
        body: JSON.stringify(payload),
      });
      const rawBody = await res.text();
      let parsed: any = null;
      try { parsed = JSON.parse(rawBody); } catch {}
      if (res.ok) {
        logger.info({ provider: 'brevo', kind, from: senderEmail, messageId: parsed?.messageId, appName }, `${kind} email delivered via Brevo HTTPS API`);
        return { delivered: true, provider: 'brevo' };
      }
      const msg = sanitizeProviderError(parsed?.message || parsed?.code || `HTTP ${res.status}`, secretsToScrub);
      errors.push(`Brevo: ${msg}`);
      logger.warn({ status: res.status, kind, err: msg }, `Brevo HTTPS API failed for ${kind}; trying next provider`);
    } catch (err: any) {
      const msg = sanitizeProviderError(err?.message || 'Brevo request failed', secretsToScrub);
      errors.push(`Brevo: ${msg}`);
      logger.warn({ kind, err: msg }, `Brevo HTTPS API error for ${kind}; trying next provider`);
    }
  }

  // 3) Direct Gmail SMTP (works locally / on hosts where ports 465 or 587 are open)
  if (smtpUser && smtpPass) {
    const smtpAttempts: Array<{ port: number; secure: boolean; requireTLS?: boolean }> = [
      { port: 465, secure: true },
      { port: 587, secure: false, requireTLS: true },
    ];
    let lastSmtpErr = '';
    for (const attempt of smtpAttempts) {
      const transporter = nodemailer.createTransport({
        host: 'smtp.gmail.com',
        port: attempt.port,
        secure: attempt.secure,
        requireTLS: attempt.requireTLS,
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
            to,
            subject,
            text,
            html,
            headers: {
              'Auto-Submitted': 'auto-generated',
              'X-Auto-Response-Suppress': 'All',
            },
          }),
          SMTP_SOCKET_TIMEOUT_MS + 2000,
          `Gmail SMTP:${attempt.port}`
        );
        logger.info({ provider: 'smtp', port: attempt.port, kind, from: smtpUser, appName }, `${kind} email delivered via Gmail SMTP`);
        return { delivered: true, provider: 'smtp' };
      } catch (smtpErr: any) {
        lastSmtpErr = sanitizeProviderError(smtpErr?.message || `Gmail SMTP:${attempt.port} failed`, secretsToScrub);
        logger.warn({ port: attempt.port, kind, from: smtpUser, err: lastSmtpErr }, `Gmail SMTP:${attempt.port} failed for ${kind}`);
        // Don't retry 587 on explicit auth failure
        if (/535|invalid login|username and password not accepted|badcredentials/i.test(lastSmtpErr)) {
          break;
        }
      } finally {
        try { transporter.close(); } catch {}
      }
    }
    errors.push(
      isSmtpNetworkBlockError(lastSmtpErr)
        ? `Gmail SMTP unreachable (${lastSmtpErr}; Render Free blocks outbound ports 465/587)`
        : `Gmail SMTP: ${lastSmtpErr}`
    );
  } else {
    errors.push('SMTP_USER/SMTP_PASS not configured');
  }

  // 4) Resend HTTPS API fallback (port 443; requires verified domain for non-owner recipients)
  if (env.RESEND_API_KEY) {
    try {
      const fromAddress = resolveResendFromAddress();
      const result = await withTimeout(
        resend.emails.send({
          from: fromAddress,
          reply_to: smtpUser || undefined,
          to,
          subject,
          text,
          html,
          headers: { 'Auto-Submitted': 'auto-generated' },
        }),
        RESEND_TIMEOUT_MS,
        'Resend API'
      );
      if (result.error) {
        const resendMsg = sanitizeProviderError(result.error.message, secretsToScrub);
        const hint = /only send testing emails|verify a domain/i.test(resendMsg)
          ? 'Resend sandbox cannot deliver to unverified recipients (verify a domain or set GMAIL_WEBAPP_URL / BREVO_API_KEY)'
          : `Resend: ${resendMsg}`;
        errors.push(hint);
        logger.error({ kind, fromAddress, resendErr: resendMsg, errors }, `${kind} failed across all email providers`);
        return { delivered: false, error: errors.join('; ') };
      }
      logger.info({ provider: 'resend', kind, id: result.data?.id, fromAddress }, `${kind} email sent via Resend fallback`);
      return { delivered: true, provider: 'resend' };
    } catch (resendErr: any) {
      const msg = sanitizeProviderError(resendErr?.message || 'Resend API failed', secretsToScrub);
      errors.push(`Resend: ${msg}`);
      logger.error({ kind, resendErr: msg, errors }, `${kind} failed across all email providers`);
      return { delivered: false, error: errors.join('; ') };
    }
  }

  logger.error({ kind, errors }, `${kind} failed across all email providers`);
  return { delivered: false, error: errors.join('; ') || 'No email provider configured' };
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

  const html = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Reset Your Password</title></head>
<body style="margin:0;padding:0;background-color:#090b0d;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#e4eeea;">
  <table width="100%" border="0" cellspacing="0" cellpadding="0" style="background-color:#090b0d;padding:40px 16px;">
    <tr><td align="center">
      <table width="100%" border="0" cellspacing="0" cellpadding="0" style="max-width:540px;background-color:#121519;border:1px solid #263033;border-radius:14px;overflow:hidden;">
        <tr><td style="padding:28px 32px 20px 32px;border-bottom:1px solid #1f2729;">
          <span style="font-size:20px;font-weight:800;color:#e4eeea;">Amygdala</span>
          <span style="font-size:11px;background:#123b36;color:#a9cdb8;border:1px solid #3e8e7e;padding:2px 8px;border-radius:999px;margin-left:8px;font-weight:700;text-transform:uppercase;">Security</span>
        </td></tr>
        <tr><td style="padding:32px;">
          <h1 style="margin:0 0 14px 0;font-size:20px;font-weight:700;color:#e4eeea;">Password Reset Request</h1>
          <p style="margin:0 0 20px 0;font-size:14px;line-height:1.6;color:#98a2a0;">
            We received a request to reset the password for your <strong style="color:#e4eeea;">${safeApp}</strong> account (<strong style="color:#e4eeea;">${safeEmail}</strong>).
          </p>
          <table border="0" cellspacing="0" cellpadding="0" style="margin:24px 0;">
            <tr><td align="center" style="border-radius:10px;background:#2f7a6b;">
              <a href="${safeResetUrl}" target="_blank" style="font-size:14px;font-weight:700;color:#f4f9f7;text-decoration:none;padding:12px 24px;border-radius:10px;display:inline-block;">Reset Password &rarr;</a>
            </td></tr>
          </table>
          <p style="margin:22px 0 8px 0;font-size:11.5px;font-weight:600;text-transform:uppercase;color:#7e8a87;">Or use this single-use reset token:</p>
          <div style="background-color:#090b0d;border:1px solid #263033;border-radius:8px;padding:12px 14px;font-family:'Courier New',Courier,monospace;font-size:13px;color:#a9cdb8;word-break:break-all;">${safeToken}</div>
          <p style="margin:22px 0 0 0;font-size:12px;line-height:1.6;color:#7e8a87;border-top:1px solid #1f2729;padding-top:18px;">
            This link is valid for <strong>30 minutes</strong> and can only be used once.
          </p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>`;

  return deliverEmail({ to: email, subject: `Reset your ${displayApp} password`, text, html, kind: 'Password reset', appName: displayApp });
}

export async function sendSignupOtpEmail(
  email: string,
  otpCode: string,
  appName?: string
): Promise<EmailDeliveryResult> {
  const displayApp = (appName || 'Amygdala').replace(/[\r\n]/g, ' ').trim() || 'Amygdala';
  const safeApp = escapeHtml(displayApp);
  const safeEmail = escapeHtml(email);
  const safeCode = escapeHtml(otpCode);

  const text = `Hello,

Welcome to ${displayApp}! Use this one-time verification code to confirm your email address and finish creating your account:

${otpCode}

This code expires in 10 minutes and can only be used once. Do not share it with anyone.

If you did not try to create an account, you can safely ignore this email.

Best regards,
The Amygdala Security Team`;

  const html = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Verify Your Email</title></head>
<body style="margin:0;padding:0;background-color:#090b0d;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#e4eeea;">
  <table width="100%" border="0" cellspacing="0" cellpadding="0" style="background-color:#090b0d;padding:40px 16px;">
    <tr><td align="center">
      <table width="100%" border="0" cellspacing="0" cellpadding="0" style="max-width:480px;background-color:#121519;border:1px solid #263033;border-radius:14px;overflow:hidden;">
        <tr><td style="padding:24px 28px;border-bottom:1px solid #1f2729;">
          <span style="font-size:19px;font-weight:800;color:#e4eeea;">Amygdala</span>
          <span style="font-size:11px;background:#123b36;color:#a9cdb8;border:1px solid #3e8e7e;padding:2px 8px;border-radius:999px;margin-left:8px;font-weight:700;text-transform:uppercase;">Verify Email</span>
        </td></tr>
        <tr><td style="padding:28px;">
          <h1 style="margin:0 0 12px 0;font-size:19px;color:#e4eeea;">Welcome to ${safeApp}</h1>
          <p style="margin:0 0 20px 0;font-size:13.5px;line-height:1.6;color:#98a2a0;">
            Enter this one-time code to verify <strong style="color:#e4eeea;">${safeEmail}</strong> and activate your account:
          </p>
          <div style="background:#090b0d;border:1px solid #3e8e7e;border-radius:10px;padding:18px;text-align:center;font-family:'Courier New',Courier,monospace;font-size:32px;font-weight:800;letter-spacing:8px;color:#e4eeea;">${safeCode}</div>
          <p style="margin:20px 0 0 0;font-size:12px;line-height:1.5;color:#7e8a87;">
            Expires in <strong>10 minutes</strong>. Single-use only. You will not need an email OTP again on normal sign-ins.
          </p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>`;

  return deliverEmail({ to: email, subject: `Verify your ${displayApp} account`, text, html, kind: 'Signup OTP', appName: displayApp });
}

export async function sendLoginOtpEmail(
  email: string,
  otpCode: string,
  appName?: string
): Promise<EmailDeliveryResult> {
  const displayApp = (appName || 'Amygdala').replace(/[\r\n]/g, ' ').trim() || 'Amygdala';
  const safeApp = escapeHtml(displayApp);
  const safeEmail = escapeHtml(email);
  const safeCode = escapeHtml(otpCode);

  const text = `Hello,

Use this one-time verification code to finish signing in to your ${displayApp} account:

${otpCode}

This code expires in 5 minutes and can only be used once. Do not share it with anyone.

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
          <div style="background:#090b0d;border:1px solid #3e8e7e;border-radius:10px;padding:18px;text-align:center;font-family:'Courier New',Courier,monospace;font-size:32px;font-weight:800;letter-spacing:8px;color:#e4eeea;">${safeCode}</div>
          <p style="margin:20px 0 0 0;font-size:12px;line-height:1.5;color:#7e8a87;">Expires in <strong>5 minutes</strong>. Single-use only.</p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>`;

  return deliverEmail({ to: email, subject: `Your ${displayApp} sign-in code`, text, html, kind: 'Login OTP', appName: displayApp });
}
