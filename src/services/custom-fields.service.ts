import { query } from '../db/client';
import { logger } from '../utils/logger';

export type CustomFieldType = 'text' | 'number' | 'phone' | 'email' | 'date' | 'select';

export interface CustomFieldDef {
  key: string;
  label: string;
  type: CustomFieldType;
  required: boolean;
  options?: string[];
}

const VALID_TYPES = new Set<CustomFieldType>(['text', 'number', 'phone', 'email', 'date', 'select']);
const MAX_CUSTOM_FIELDS = 30;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PHONE_RE = /^[+\d()\-\s]{5,25}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

let schemaReady = false;

export async function ensureCustomFieldsSchema(): Promise<void> {
  if (schemaReady) return;
  try {
    await query("ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS custom_fields JSONB NOT NULL DEFAULT '[]'::jsonb");
    await query("ALTER TABLE users ADD COLUMN IF NOT EXISTS custom_data JSONB NOT NULL DEFAULT '{}'::jsonb");
    await query("ALTER TABLE pending_signups ADD COLUMN IF NOT EXISTS custom_data JSONB NOT NULL DEFAULT '{}'::jsonb");
    await query("ALTER TABLE past_users ADD COLUMN IF NOT EXISTS custom_data JSONB NOT NULL DEFAULT '{}'::jsonb");
    schemaReady = true;
  } catch (err) {
    logger.warn({ err }, 'Could not auto-ensure custom_fields schema');
  }
}

export function slugifyFieldKey(raw: string): string {
  return String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .replace(/^(\d)/, 'f_$1')
    .slice(0, 50);
}

export function normalizeCustomFields(raw: any): CustomFieldDef[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const result: CustomFieldDef[] = [];

  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const rawLabel = String(item.label || item.name || item.key || '').trim().slice(0, 80);
    const key = slugifyFieldKey(item.key || item.name || rawLabel);
    if (!key || seen.has(key)) continue;
    const label = rawLabel || key.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
    const rawType = String(item.type || 'text').toLowerCase() as CustomFieldType;
    const type: CustomFieldType = VALID_TYPES.has(rawType) ? rawType : 'text';
    const required = Boolean(item.required);

    const def: CustomFieldDef = { key, label, type, required };
    if (type === 'select') {
      const opts = Array.isArray(item.options)
        ? item.options.map((o: any) => String(o || '').trim()).filter(Boolean)
        : typeof item.options === 'string'
          ? item.options.split(',').map((o: string) => o.trim()).filter(Boolean)
          : [];
      def.options = Array.from(new Set<string>(opts)).slice(0, 50);
    }

    seen.add(key);
    result.push(def);
    if (result.length >= MAX_CUSTOM_FIELDS) break;
  }

  return result;
}

export function getProjectCustomFields(raw: any): CustomFieldDef[] {
  if (!raw) return [];
  if (Array.isArray(raw)) return normalizeCustomFields(raw);
  if (typeof raw === 'string') {
    try {
      return normalizeCustomFields(JSON.parse(raw));
    } catch {
      return [];
    }
  }
  return [];
}

export function parseCustomDataObject(raw: any): Record<string, any> {
  if (!raw) return {};
  if (typeof raw === 'object' && !Array.isArray(raw)) return { ...raw };
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }
  return {};
}

export function getMissingRequiredFields(
  defs: CustomFieldDef[],
  data: Record<string, any> | null | undefined
): string[] {
  if (!defs || defs.length === 0) return [];
  const obj = parseCustomDataObject(data);
  const missing: string[] = [];
  for (const field of defs) {
    if (!field.required) continue;
    const val = obj[field.key];
    if (val === undefined || val === null || String(val).trim() === '') {
      missing.push(field.key);
    }
  }
  return missing;
}

export function validateAndMergeCustomData(params: {
  defs: CustomFieldDef[];
  existing?: Record<string, any> | null;
  submitted?: any;
  requireAll?: boolean;
}): {
  ok: true;
  data: Record<string, any>;
  missingRequired: string[];
} | {
  ok: false;
  error: string;
  code: 'CUSTOM_FIELDS_REQUIRED' | 'INVALID_CUSTOM_FIELD';
  missingFields?: string[];
  field?: string;
} {
  const { defs, existing, submitted, requireAll = false } = params;
  const base = parseCustomDataObject(existing);

  // Zero-impact fast path for projects with no custom fields configured (e.g., Dogear)
  if (!defs || defs.length === 0) {
    return { ok: true, data: base, missingRequired: [] };
  }

  const incoming = parseCustomDataObject(submitted);
  const merged: Record<string, any> = { ...base };
  const allowedKeys = new Map(defs.map((d) => [d.key, d]));

  for (const [k, rawVal] of Object.entries(incoming)) {
    const def = allowedKeys.get(k) || allowedKeys.get(slugifyFieldKey(k));
    if (!def) continue; // Ignore unconfigured keys safely without crashing
    if (rawVal === null || rawVal === undefined || String(rawVal).trim() === '') {
      merged[def.key] = null;
      continue;
    }

    const strVal = String(rawVal).trim();
    if (strVal.length > 500) {
      return {
        ok: false,
        code: 'INVALID_CUSTOM_FIELD',
        field: def.key,
        error: `${def.label} must be 500 characters or fewer.`,
      };
    }

    if (def.type === 'number') {
      const n = Number(strVal);
      if (!Number.isFinite(n)) {
        return { ok: false, code: 'INVALID_CUSTOM_FIELD', field: def.key, error: `${def.label} must be a valid number.` };
      }
      merged[def.key] = n;
    } else if (def.type === 'email') {
      if (!EMAIL_RE.test(strVal)) {
        return { ok: false, code: 'INVALID_CUSTOM_FIELD', field: def.key, error: `${def.label} must be a valid email address.` };
      }
      merged[def.key] = strVal.toLowerCase();
    } else if (def.type === 'phone') {
      if (!PHONE_RE.test(strVal)) {
        return { ok: false, code: 'INVALID_CUSTOM_FIELD', field: def.key, error: `${def.label} must be a valid phone number.` };
      }
      merged[def.key] = strVal;
    } else if (def.type === 'date') {
      if (!DATE_RE.test(strVal) || Number.isNaN(Date.parse(strVal))) {
        return { ok: false, code: 'INVALID_CUSTOM_FIELD', field: def.key, error: `${def.label} must be in YYYY-MM-DD format.` };
      }
      merged[def.key] = strVal;
    } else if (def.type === 'select') {
      if (def.options && def.options.length > 0 && !def.options.includes(strVal)) {
        return {
          ok: false,
          code: 'INVALID_CUSTOM_FIELD',
          field: def.key,
          error: `${def.label} must be one of: ${def.options.join(', ')}.`,
        };
      }
      merged[def.key] = strVal;
    } else {
      merged[def.key] = strVal;
    }
  }

  const missingRequired = getMissingRequiredFields(defs, merged);
  if (requireAll && missingRequired.length > 0) {
    const labels = missingRequired.map((k) => allowedKeys.get(k)?.label || k);
    return {
      ok: false,
      code: 'CUSTOM_FIELDS_REQUIRED',
      missingFields: missingRequired,
      error: `Please provide required profile field(s): ${labels.join(', ')}.`,
    };
  }

  return { ok: true, data: merged, missingRequired };
}

export async function getClientCustomFields(clientId?: string | null): Promise<CustomFieldDef[]> {
  if (!clientId) return [];
  try {
    const res = await query('SELECT custom_fields FROM api_clients WHERE id = $1 LIMIT 1', [clientId]);
    if (res.rows.length === 0) return [];
    return getProjectCustomFields(res.rows[0].custom_fields);
  } catch (err: any) {
    if (err?.code === '42703') return [];
    logger.warn({ err, clientId }, 'Could not read project custom_fields');
    return [];
  }
}

export async function getOAuthProfileGapHash(clientId: string | null, userId: string): Promise<string> {
  if (!clientId) return '';
  try {
    const defs = await getClientCustomFields(clientId);
    if (defs.length === 0) return '';
    const uRes = await query('SELECT custom_data FROM users WHERE id = $1 LIMIT 1', [userId]);
    const existing = uRes.rows[0]?.custom_data || {};
    const missing = getMissingRequiredFields(defs, existing);
    if (missing.length === 0) return '';
    return `&profile_incomplete=true&missing_fields=${encodeURIComponent(missing.join(','))}`;
  } catch (err: any) {
    if (err?.code === '42703') return '';
    logger.warn({ err, clientId, userId }, 'Could not check OAuth custom profile completion');
    return '';
  }
}
