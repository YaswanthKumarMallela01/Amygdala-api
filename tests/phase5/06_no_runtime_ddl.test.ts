import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

function listTsFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      // Exclude migrations directory
      if (full.includes(path.join('src', 'db', 'migrations'))) continue;
      listTsFiles(full, out);
    } else if (entry.name.endsWith('.ts')) {
      if (full.endsWith(path.join('src', 'db', 'migrate.ts'))) continue;
      out.push(full);
    }
  }
  return out;
}

test('Phase 5.6: no CREATE TABLE or ALTER TABLE calls remain in runtime request paths', () => {
  const files = listTsFiles(path.join(process.cwd(), 'src'));
  const offenders: string[] = [];
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    if (/\b(CREATE\s+TABLE|ALTER\s+TABLE)\b/i.test(content)) {
      offenders.push(path.relative(process.cwd(), file));
    }
  }
  assert.deepEqual(offenders, [], `Found runtime DDL in: ${offenders.join(', ')}`);
});

test('Phase 5.6: migration 016 consolidates all former runtime schema DDL', () => {
  assert.ok(fs.existsSync('src/db/migrations/016_phase5_consolidate_schema.sql'), 'Missing migration 016');
  const sql = fs.readFileSync('src/db/migrations/016_phase5_consolidate_schema.sql', 'utf8');
  assert.match(sql, /CREATE TABLE IF NOT EXISTS pending_signups/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS login_otp_codes/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS project_otp_challenges/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS past_users/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS tenant_login_sessions/i);
});
