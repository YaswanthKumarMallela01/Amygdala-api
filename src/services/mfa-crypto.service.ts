import crypto from 'node:crypto';
import { env } from '../config/env';
import { logger } from '../utils/logger';

const CIPHER_PREFIX = 'enc:v1:';
const IV_BYTES = 12;
const KEY_BYTES = 32;

let cachedKey: Buffer | null = null;
let cachedKeySource: string | null = null;
let warnedFallback = false;

function deriveEncryptionKey(): Buffer {
  const raw = env.MFA_ENCRYPTION_KEY || process.env.MFA_ENCRYPTION_KEY;
  if (raw && raw.trim()) {
    const trimmed = raw.trim();
    if (cachedKey && cachedKeySource === `env:${trimmed}`) return cachedKey;

    let keyBuf: Buffer | null = null;
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      keyBuf = Buffer.from(trimmed, 'hex');
    } else {
      try {
        const b64 = Buffer.from(trimmed, 'base64');
        if (b64.length === KEY_BYTES) {
          keyBuf = b64;
        }
      } catch {
        keyBuf = null;
      }
    }
    if (!keyBuf || keyBuf.length !== KEY_BYTES) {
      keyBuf = crypto.createHash('sha256').update(trimmed, 'utf8').digest();
    }
    cachedKey = keyBuf;
    cachedKeySource = `env:${trimmed}`;
    return keyBuf;
  }

  // Fallback derived deterministically from JWT_PRIVATE_KEY via HKDF so existing deployments keep working
  const fallbackSource = `jwt:${env.JWT_PRIVATE_KEY}`;
  if (cachedKey && cachedKeySource === fallbackSource) return cachedKey;

  if (!warnedFallback) {
    warnedFallback = true;
    logger.warn(
      'MFA_ENCRYPTION_KEY is not set; deriving AES-256-GCM MFA encryption key from JWT_PRIVATE_KEY. Set a dedicated 32-byte MFA_ENCRYPTION_KEY in production so JWT rotation does not affect MFA secrets.'
    );
  }
  const derived = crypto.hkdfSync(
    'sha256',
    Buffer.from(env.JWT_PRIVATE_KEY, 'utf8'),
    Buffer.from('amygdala-mfa-secret-salt-v1', 'utf8'),
    Buffer.from('amygdala-totp-aes-256-gcm', 'utf8'),
    KEY_BYTES
  );
  cachedKey = Buffer.from(derived);
  cachedKeySource = fallbackSource;
  return cachedKey;
}

export function isEncryptedMfaSecret(value: string): boolean {
  return typeof value === 'string' && value.startsWith(CIPHER_PREFIX);
}

export function encryptMfaSecret(plaintext: string, keyOverride?: Buffer): string {
  const key = keyOverride || deriveEncryptionKey();
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${CIPHER_PREFIX}${iv.toString('base64url')}:${authTag.toString('base64url')}:${ciphertext.toString('base64url')}`;
}

export function decryptMfaSecret(stored: string, keyOverride?: Buffer): string {
  if (!isEncryptedMfaSecret(stored)) {
    // Legacy plaintext secret compatibility for existing rows created before Phase 5.4
    return stored;
  }
  const payload = stored.slice(CIPHER_PREFIX.length);
  const parts = payload.split(':');
  if (parts.length !== 3) {
    throw new Error('Malformed encrypted MFA secret');
  }
  const [ivB64, tagB64, ctB64] = parts;
  const iv = Buffer.from(ivB64, 'base64url');
  const authTag = Buffer.from(tagB64, 'base64url');
  const ciphertext = Buffer.from(ctB64, 'base64url');
  if (iv.length !== IV_BYTES || authTag.length !== 16) {
    throw new Error('Invalid encrypted MFA secret envelope');
  }
  const key = keyOverride || deriveEncryptionKey();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

export function normalizeRecoveryCode(code: string): string {
  return String(code || '').toUpperCase().replace(/[^A-F0-9]/g, '');
}

export function hashRecoveryCode(code: string): string {
  const normalized = normalizeRecoveryCode(code);
  return crypto.createHash('sha256').update(`amygdala-recovery:${normalized}`, 'utf8').digest('hex');
}

export function generateRecoveryCodes(count: number = 10): { plaintext: string[]; hashes: string[] } {
  const plaintext: string[] = [];
  const hashes: string[] = [];
  const seen = new Set<string>();
  while (plaintext.length < count) {
    const raw = crypto.randomBytes(6).toString('hex').toUpperCase(); // 12 hex chars
    const formatted = `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
    if (seen.has(formatted)) continue;
    seen.add(formatted);
    plaintext.push(formatted);
    hashes.push(hashRecoveryCode(formatted));
  }
  return { plaintext, hashes };
}
