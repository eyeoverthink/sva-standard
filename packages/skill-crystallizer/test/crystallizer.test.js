// Regression tests for the 2026-12-04 review of @eyeoverthink/skill-crystallizer 1.2.0.
// Run from the package folder: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { induce, leaveOneOut, applySpec, explainApply, novelWording, numberTokens, compileSpec, modifierWords } from '../binder-induction.js';

const skill = { name: 'sequential_discount', params: { type: 'object', properties: {
  price: { type: 'number', description: 'original price' },
  d1: { type: 'number', description: 'first discount as decimal fraction' },
  d2: { type: 'number', description: 'second discount as decimal fraction' } } } };
const pos = [
  { task: 'A $100 jacket is 20% off, then an extra 10% off. What is the final price?', input: { price: 100, d1: 0.2, d2: 0.1 } },
  { task: 'A $80 pair of shoes is 15% off, then an extra 20% off. What is the final price?', input: { price: 80, d1: 0.15, d2: 0.2 } },
  { task: 'A $150 backpack is 30% off, then an extra 5% off. What is the final price?', input: { price: 150, d1: 0.3, d2: 0.05 } },
];
const neg = [{ task: 'A $200 desk is 20% off, then 8% sales tax is added. What is the final price?' }];
const routes = (spec, examples, task) => Boolean(applySpec(spec, task) && novelWording(examples, task).length === 0);

test('README behaviour is unchanged: the coat routes, the sales-tax trap is refused, LOO passes', () => {
  const { spec } = induce(pos, neg, skill);
  assert.deepEqual(applySpec(spec, 'A $240 coat is 25% off, then an extra 10% off. What is the final price?'), { price: 240, d1: 0.25, d2: 0.1 });
  assert.equal(routes(spec, pos, 'A $200 laptop is 20% off, then 8% sales tax is added. What is the final price?'), false);
  assert.deepEqual(leaveOneOut(pos, neg, skill).map((r) => r.ok), [true, true, true]);
});

test('a quantity written as a word is refused, not answered wrongly (1.2.0 answered 162; correct is 324)', () => {
  const { spec } = induce(pos, neg, skill);
  const task = 'Two $240 coats are each 25% off, then an extra 10% off. What is the final price?';
  assert.equal(applySpec(spec, task), null);
  assert.equal(explainApply(spec, task).refused, 'modifier');
  assert.equal(routes(spec, pos, task), false);
  assert.ok(novelWording(pos, task).some((w) => w.startsWith('two')));
});

test('a negation is refused (1.2.0 routed "is not 25% off")', () => {
  const { spec } = induce(pos, neg, skill);
  for (const task of [
    'A $240 coat is not 25% off, then an extra 10% off. What is the final price?',
    "A $240 coat isn't 25% off, then an extra 10% off. What is the final price?",
    'A $240 coat, without the 25% off, then an extra 10% off. What is the final price?',
  ]) {
    assert.equal(applySpec(spec, task), null, task);
    assert.equal(explainApply(spec, task).refused, 'modifier', task);
  }
});

test('modifiers seen in positive examples are allowed', () => {
  const p2 = pos.map((e) => ({ ...e, task: e.task.replace(/^A /, 'Each ') }));
  const { spec } = induce(p2, neg, skill);
  assert.deepEqual(applySpec(spec, 'Each $240 coat is 25% off, then an extra 10% off. What is the final price?'), { price: 240, d1: 0.25, d2: 0.1 });
  assert.equal(applySpec(spec, 'Each $240 coat is not 25% off, then an extra 10% off. What is the final price?'), null);
  assert.deepEqual(modifierWords("Two coats aren't each on sale"), ["each", "n't", 'two']);
});

test('when two rules fit the examples, a task on which they disagree is refused as ambiguous', () => {
  const posEq = [
    { task: 'A $100 jacket is 20% off, then an extra 20% off. What is the final price?', input: { price: 100, d1: 0.2, d2: 0.2 } },
    { task: 'A $80 pair of shoes is 15% off, then an extra 15% off. What is the final price?', input: { price: 80, d1: 0.15, d2: 0.15 } },
    { task: 'A $150 backpack is 30% off, then an extra 30% off. What is the final price?', input: { price: 150, d1: 0.3, d2: 0.3 } },
  ];
  const { spec } = induce(posEq, neg, skill);
  assert.ok(spec.alternatives.d1 || spec.alternatives.d2, 'the second fitting rule is recorded');
  const r = explainApply(spec, 'A $240 coat is 40% off, then an extra 10% off. What is the final price?');
  assert.equal(r.input, null);
  assert.equal(r.refused, 'ambiguous');
  // Where the alternatives agree, the task still binds.
  assert.deepEqual(applySpec(spec, 'A $240 coat is 25% off, then an extra 25% off. What is the final price?'), { price: 240, d1: 0.25, d2: 0.25 });
  // Rules that pick the same number in every example are one rule, not an ambiguity.
  assert.equal(induce(pos, neg, skill).spec.alternatives.price, undefined);
});

test('numbers with thousands separators and other currency signs are parsed as one currency value', () => {
  assert.deepEqual(numberTokens('A $1,200 laptop is 20% off').map((t) => [t.v, t.kind]), [[1200, 'currency'], [20, 'percent']]);
  assert.deepEqual(numberTokens('A €240 coat is 25% off').map((t) => [t.v, t.kind]), [[240, 'currency'], [25, 'percent']]);
  assert.deepEqual(numberTokens('items 1,2,3').map((t) => t.v), [1, 2, 3]);
  const { spec } = induce(pos, neg, skill);
  assert.deepEqual(applySpec(spec, 'A $1,200 laptop is 25% off, then an extra 10% off. What is the final price?'), { price: 1200, d1: 0.25, d2: 0.1 });
});

test('compiled binder agrees with applySpec, including refusals', () => {
  const { spec } = induce(pos, neg, skill);
  const bind = new Function(`${compileSpec(spec)}; return bind;`)();
  for (const t of [
    'A $240 coat is 25% off, then an extra 10% off. What is the final price?',
    'Two $240 coats are each 25% off, then an extra 10% off. What is the final price?',
    'A $240 coat is not 25% off, then an extra 10% off. What is the final price?',
    'A $200 laptop is 20% off, then 8% sales tax is added. What is the final price?',
  ]) assert.deepEqual(bind(t), applySpec(spec, t), t);
});

test('a spec induced by 1.2.0 (no modifiers/alternatives fields) still applies, refusing modifiers', () => {
  const old = { shapes: ['1,2,0'], params: { price: { kind: 'currency', k: 0, scale: 1 }, d1: { kind: 'percent', k: 0, scale: 0.01 }, d2: { kind: 'percent', k: -1, scale: 0.01 } }, blockWords: [], contextBlock: { kinds: ['percent'], words: ['tax'] } };
  assert.deepEqual(applySpec(old, 'A $240 coat is 25% off, then an extra 10% off. What is the final price?'), { price: 240, d1: 0.25, d2: 0.1 });
  assert.equal(applySpec(old, 'Two $240 coats are each 25% off, then an extra 10% off. What is the final price?'), null);
});

test('CLI reports the refusal reason', () => {
  const bin = fileURLToPath(new URL('../bin/skill-crystallizer.js', import.meta.url));
  const out = JSON.parse(execFileSync(process.execPath, [bin, 'Two $240 coats are each 25% off, then an extra 10% off. What is the final price?'], { encoding: 'utf8' }));
  assert.equal(out.routed, false);
  assert.equal(out.answer, null);
  assert.equal(out.refused.reason, 'modifier');
});
