import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

test('Phase 5.5: all three OTP verify functions use atomic conditional UPDATE for attempt counting and consumption', () => {
  const src = fs.readFileSync('src/services/otp.service.ts', 'utf8');

  // Verify no non-atomic `SET attempts = $1` (computed in JS) remains
  assert.doesNotMatch(src, /const nextAttempts = Number\(row\.attempts\) \+ 1;/, 'Attempt increment must happen atomically in SQL');

  // Verify all 3 tables perform atomic conditional attempt increments (attempts = attempts + 1)
  const incMatches = src.match(/attempts\s*=\s*attempts\s*\+\s*1/gi) || [];
  assert.ok(incMatches.length >= 3, `Expected at least 3 atomic SQL attempt increments, found ${incMatches.length}`);

  // Verify all 3 tables perform atomic consumption guarded by used=false / verified=false and returning row
  assert.match(src, /UPDATE login_otp_codes[\s\S]*?used\s*=\s*true[\s\S]*?AND\s+used\s*=\s*false[\s\S]*?RETURNING/i);
  assert.match(src, /UPDATE pending_signups[\s\S]*?verified\s*=\s*true[\s\S]*?AND\s+verified\s*=\s*false[\s\S]*?RETURNING/i);
  assert.match(src, /UPDATE project_otp_challenges[\s\S]*?used\s*=\s*true[\s\S]*?AND\s+used\s*=\s*false[\s\S]*?RETURNING/i);

  // Verify all 3 consume queries enforce expiration and attempt limit atomically in SQL WHERE clause
  const attemptsGuardMatches = src.match(/attempts\s*<\s*\$\d+/gi) || [];
  assert.ok(attemptsGuardMatches.length >= 3, `Expected atomic attempts < $N guard in all 3 verify paths, found ${attemptsGuardMatches.length}`);
});

test('Phase 5.5: atomic OTP SQL enforces expires_at > now() and uses constant-time hash comparison', () => {
  const src = fs.readFileSync('src/services/otp.service.ts', 'utf8');
  const expiresGuardMatches = src.match(/expires_at\s*>\s*now\(\)/gi) || [];
  assert.ok(expiresGuardMatches.length >= 4, `Expected atomic expires_at > now() guard in all 3 verify paths (4 queries incl. nullable client_id), found ${expiresGuardMatches.length}`);
  assert.match(src, /timingSafeEqual/, 'OTP hash comparison must remain constant-time');
});
