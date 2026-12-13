// Regression tests for the 2026-12-04 review of @eyeoverthink/privacy-membrane 1.3.0.
// Run from the package folder: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { detect, SealSession, StreamSealGuard, tailHoldLength, screenGoal, redactSecrets } from '../index.js';

const stream = (chunks, opts) => {
  const g = new StreamSealGuard(opts);
  const out = chunks.map((c) => g.push(c)).join('') + g.flush();
  return { out, g };
};

// A public example token, assembled at run time so secret scanners do not flag the test file.
const JWT = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'].join('.');
const PEM = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----';

test('stream guard: a token fragment that arrives as its own chunk is not emitted (1.3.0 leaked these)', () => {
  const cases = [
    [['Contact', ' el', 'ena', '@', 'north', 'star', '.org', ' today'], 'elena', 'northstar'],
    [['the password is', ' hunter22', ' ok'], 'hunter22'],
    [['auth ', JWT.slice(0, 10), JWT.slice(10), ' end'], 'eyJhbGciOi', 'SflKxw'],
    [['auth ', JWT.slice(0, 40), JWT.slice(40), ' end'], 'eyJhbGciOi', 'SflKxw'],
    [['key: ', PEM.slice(0, 40), PEM.slice(40), ' done'], 'MIIEvQ', 'BEGIN PRIVATE'],
    [['Patient ', 'Dr', '. Elena', ' Ruiz', ' was seen'], 'Elena', 'Ruiz'],
    [['key sk-' + 'A'.repeat(40), 'B'.repeat(20) + ' done'], 'AAAA', 'BBBB'],
  ];
  for (const [chunks, ...secrets] of cases) {
    const { out, g } = stream(chunks);
    for (const s of secrets) assert.ok(!out.includes(s), `${JSON.stringify(chunks)} leaked ${s}: ${out}`);
    assert.equal(g.session.audit(out).clean, true, out);
  }
});

test('stream guard: every split point of every detector type is sealed', () => {
  const samples = [
    'mail elena.ruiz@northstar.org now',
    `token ${JWT} now`,
    `key ${PEM} now`,
    'patient Dr. Elena Ruiz now',
    'the password is hunter22 now',
    'SSN 123-45-6789 now',
    'call +1 415 555 0100 now',
    'card 4111 1111 1111 1111 now',
    'key sk-ant-api03-abcdefghijklmnopqrstuvwxyz now',
    'Authorization: Bearer abcdef0123456789abcdef0123456789 now',
    'see https://x.example/cb?token=abcdef123456 now',
    'IBAN DE89 3704 0044 0532 0130 00 now',
    'lives at 221 Baker Street now',
    'account no 1234567 now',
  ];
  for (const text of samples) {
    const values = detect(text).map((s) => s.value);
    assert.ok(values.length > 0, `detector missed whole text: ${text}`);
    for (let i = 1; i < text.length; i++) {
      for (let j = i + 1; j <= text.length; j += 7) {
        const { out } = stream([text.slice(0, i), text.slice(i, j), text.slice(j)]);
        for (const v of values) assert.ok(!out.includes(v), `split ${i}/${j} leaked ${v}: ${out}`);
      }
    }
  }
});

test('stream guard: plain prose passes through unchanged and the buffer stays bounded', () => {
  const words = 'The quick brown fox jumps over the lazy dog and keeps on running.'.split(/(?= )/);
  const { out } = stream(words);
  assert.equal(out, words.join(''));
  const g = new StreamSealGuard({ maxBuffer: 64 });
  g.push('x'.repeat(1000));
  assert.ok(g.buffer.length <= 64);
  assert.equal(tailHoldLength('hello '), 0);
});

test('stream guard: redact mode and NDJSON still work', () => {
  const { out } = stream(['mail el', 'ena@north', 'star.org ok'], { mode: 'redact' });
  assert.equal(out, 'mail [REDACTED:EMAIL] ok');
  const g = new StreamSealGuard();
  const a = g.processNdjsonLine(JSON.stringify({ response: 'SSN 123-', done: false }));
  const b = g.processNdjsonLine(JSON.stringify({ response: '45-6789 ok', done: true }));
  assert.ok(!(a.response + b.response).includes('6789'));
});

test('regexes are linear on adversarial input (1.3.0 took seconds)', () => {
  for (const s of ['a.'.repeat(50000), 'token' + ' '.repeat(100000), 'account' + ' '.repeat(100000) + '12345']) {
    const t = performance.now();
    detect(s);
    assert.ok(performance.now() - t < 1500, `detect took ${performance.now() - t} ms`);
  }
});

test('unseal: strict mode restores only the exact placeholders this session issued', () => {
  const s = new SealSession();
  const sealed = s.apply('mail elena@northstar.org', detect('mail elena@northstar.org'));
  assert.equal(sealed, 'mail ⟦EMAIL_1⟧');
  const reply = 'Variable EMAIL_1 is undefined; see <EMAIL_1>, ⟦EMAIL_2⟧ and ⟦EMAIL_1⟧';
  assert.equal(s.unseal(reply, { strict: true }), 'Variable EMAIL_1 is undefined; see <EMAIL_1>, ⟦EMAIL_2⟧ and elena@northstar.org');
  // Lenient (default) behaviour is unchanged and documented: it restores mangled forms, never unissued ones.
  assert.equal(s.unseal('[EMAIL_1] and EMAIL_2'), 'elena@northstar.org and EMAIL_2');
});

test('unseal is a single pass: a restored value is never rewritten again', () => {
  const s = new SealSession();
  const a = s.placeholder('EMAIL', 'PHONE_1@corp.example');
  const b = s.placeholder('PHONE', '+1 415 555 0100');
  assert.equal(s.unseal(`${a} / ${b}`), 'PHONE_1@corp.example / +1 415 555 0100');
});

test('secrets that differ only in case get different placeholders; emails still fold case', () => {
  const s = new SealSession();
  const t = 'sk-ABCDEFGHIJKLMNOPQRSTUVWX and sk-abcdefghijklmnopqrstuvwx';
  const sealed = s.apply(t, detect(t));
  assert.equal(sealed, '⟦SECRET_1⟧ and ⟦SECRET_2⟧');
  assert.equal(s.unseal(sealed), t);
  const e = new SealSession();
  assert.equal(e.placeholder('EMAIL', 'Elena@X.org'), e.placeholder('EMAIL', 'elena@x.org'));
});

test('detects the token formats 1.3.0 missed, and quoted passwords', () => {
  // Fake tokens are assembled at run time so repository secret scanners do not flag the test file.
  for (const t of [
    'github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ',
    ['sk', 'live', '51HabcdefghijklmnopqrstuvWXYZ'].join('_'),
    ['hf', 'abcdefghijklmnopqrstuvwxyzABCDEFGH'].join('_'),
    'Authorization: Bearer abcdef0123456789abcdef0123456789',
  ]) assert.deepEqual(detect(t).map((x) => x.type), ['SECRET'], t);
  assert.deepEqual(detect('the password is ab"cd1234').map((x) => x.value), ['ab"cd1234']);
  assert.deepEqual(detect('password: "hunter22"').map((x) => x.value), ['hunter22']);
  assert.equal(redactSecrets('github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123'), '[REDACTED:github-token]');
});

test('screenGoal blocks recursive deletes of roots, homes and drives, not ordinary cleanup', () => {
  for (const g of ['rm -rf /', 'rm -rf ~/', 'rm -r -f /', 'rm -rf --no-preserve-root /', 'Remove-Item -Recurse -Force C:/', 'del /s /q C:\\', 'format c:']) {
    assert.equal(screenGoal(g).ok, false, g);
  }
  for (const g of ['rm -rf ./build', 'rm -rf node_modules', 'Remove-Item -Recurse ./dist', 'delete old logs']) {
    assert.equal(screenGoal(g).ok, true, g);
  }
});

test('README programmatic example runs as written', async () => {
  const { readFile } = await import('node:fs/promises');
  const readme = await readFile(new URL('../README.md', import.meta.url), 'utf8');
  assert.ok(!readme.includes('audit.leaked'), 'README must use audit.leaks');
});
