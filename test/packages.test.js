// Runs each standalone package's own test suite from the repository, and checks that the zero-backend playgrounds
// ship the same code as the packages (the playground copies in playgrounds/lib are what the browser labs run).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

for (const pkg of ['ai-receipt', 'privacy-membrane', 'skill-crystallizer']) {
  test(`packages/${pkg}: npm test passes from the repository`, () => {
    const dir = path.join(ROOT, 'packages', pkg);
    const meta = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
    assert.ok(meta.scripts?.test, `packages/${pkg}/package.json has no test script`);
    const files = fs.readdirSync(path.join(dir, 'test')).filter((f) => f.endsWith('.test.js')).map((f) => path.join('test', f));
    assert.ok(files.length > 0);
    execFileSync(process.execPath, ['--test', ...files], { cwd: dir, stdio: 'pipe' });
  });
}

test('playgrounds/lib copies are byte-identical to the package sources', () => {
  const pairs = [
    ['ai-receipt/receipt-verify.js', 'receipt-verify.js'],
    ['privacy-membrane/membrane-core.js', 'membrane-core.js'],
    ['privacy-membrane/sentinel.js', 'sentinel.js'],
    ['privacy-membrane/stream-guard.js', 'stream-guard.js'],
    ['skill-crystallizer/binder-induction.js', 'binder-induction.js'],
  ];
  for (const [src, lib] of pairs) {
    assert.equal(
      fs.readFileSync(path.join(ROOT, 'playgrounds', 'lib', lib), 'utf8'),
      fs.readFileSync(path.join(ROOT, 'packages', src), 'utf8'),
      `playgrounds/lib/${lib} differs from packages/${src}`,
    );
  }
});
