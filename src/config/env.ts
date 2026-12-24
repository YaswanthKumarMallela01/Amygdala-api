import { z } from 'zod';
import dotenv from 'dotenv';
dotenv.config();

const envSchema = z.object({
  DATABASE_URL: z.string(),
  DATABASE_SSL_MODE: z.enum(['verify-full', 'disable', 'require-no-verify']).optional(),
  DATABASE_SSL_CA: z.string().optional(),
  GOOGLE_CLIENT_ID: z.string(),
  GOOGLE_CLIENT_SECRET: z.string(),
  GOOGLE_REDIRECT_URI: z.string(),
  GITHUB_CLIENT_ID: z.string(),
  GITHUB_CLIENT_SECRET: z.string(),
  GITHUB_REDIRECT_URI: z.string(),
  TURNSTILE_SITE_KEY: z.string(),
  TURNSTILE_SECRET_KEY: z.string(),
  RESEND_API_KEY: z.string(),
  JWT_PRIVATE_KEY: z.string().transform(v => v.replace(/\\n/g, '\n')),
  JWT_PUBLIC_KEY: z.string().transform(v => v.replace(/\\n/g, '\n')),
  JWT_PREVIOUS_PUBLIC_KEYS: z.string().optional(),
  MFA_ENCRYPTION_KEY: z.string().optional(),
  REDIS_URL: z.string(),
  APP_BASE_URL: z.string().url(),
  PORT: z.coerce.number().default(3000),
  MASTER_API_KEY: z.string().optional(),
  UNLIMITED_API_KEY_EMAILS: z.string().optional(),
  CLOUDFLARE_API_TOKEN: z.string().optional(),
  CLOUDFLARE_ACCOUNT_ID: z.string().optional(),
  SMTP_USER: z.string().optional(),
  SMTP_PASS: z.string().optional(),
  EMAIL_FROM: z.string().optional(),
  GMAIL_WEBAPP_URL: z.preprocess(
    (v) => (typeof v === 'string' && v.trim() === '' ? undefined : v),
    z.string().url().optional()
  ),
  GMAIL_WEBAPP_SECRET: z.string().optional(),
  BREVO_API_KEY: z.string().optional(),
});

export const env = envSchema.parse(process.env);
export type Env = z.infer<typeof envSchema>;
