import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

function collectTests(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectTests(full, out);
    } else if (entry.name.endsWith('.test.ts')) {
      // Skip Playwright browser tests only when explicitly requested via SKIP_BROWSER_TESTS=1
      if (process.env.SKIP_BROWSER_TESTS === '1' && entry.name.includes('.playwright.')) continue;
      out.push(path.relative(process.cwd(), full));
    }
  }
  return out;
}

const files = collectTests(path.join(process.cwd(), 'tests')).sort();
if (files.length === 0) {
  console.error('No test files found under tests/');
  process.exit(1);
}

console.log(`Running ${files.length} test files:\n${files.map((f) => `  - ${f}`).join('\n')}\n`);

const tsxCli = path.join(process.cwd(), 'node_modules', 'tsx', 'dist', 'cli.mjs');
let failed = 0;

// Run each test file in its own isolated Node process so per-file env/module state stays deterministic
for (const file of files) {
  console.log(`\n=== ${file} ===`);
  const result = spawnSync(
    process.execPath,
    [tsxCli, '--test', '--test-force-exit', file],
    { stdio: 'inherit', env: process.env }
  );
  if (result.status !== 0) {
    failed++;
    console.error(`FAILED: ${file} (exit ${result.status})`);
  }
}

console.log(`\nTest files passed: ${files.length - failed}/${files.length}`);
process.exit(failed > 0 ? 1 : 0);
