// Regression tests for @eyeoverthink/ai-receipt: the 2.0.1 score display fix, and the 2.0.0 fixes it must keep
// (key pinning, small-order key refusal, RFC 6962 raw-byte Merkle). Run from the package folder: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';
import { verifyReceipt, canonical, sha256Hex, merkleLeafHex } from '../receipt-verify.js';

const BIN = fileURLToPath(new URL('../bin/ai-receipt.js', import.meta.url));

// Mint a one-entry SVA-ER/1 receipt with a real Ed25519 key (completion entry with or without a score).
async function mint({ score, deliverable = 'the deliverable' } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('hex');
  const sig = (msg) => edSign(null, Buffer.from(msg), privateKey).toString('hex');
  const resultHash = await sha256Hex(deliverable);
  const data = { id: 'ms_test', resultHash, ...(score === undefined ? {} : { score }) };
  const entry = { seq: 1, ts: '2026-12-04T00:00:00Z', kind: 'mission.complete', actor: 'tester', data, prev: null };
  entry.hash = await sha256Hex(canonical({ seq: entry.seq, ts: entry.ts, kind: entry.kind, actor: entry.actor, data: entry.data, prev: entry.prev }));
  entry.sig = sig(entry.hash);
  entry.signer = pub;
  entry.proof = [];
  const statement = {
    type: 'sva-er.statement', missionId: 'ms_test', deliverableSha256: resultHash,
    merkleRoot: await merkleLeafHex(entry.hash), merkle: 'rfc6962-sha256', size: 1, entries: 1,
    clock: { status: 'unattested', issuedAt: '2026-12-04T00:00:00Z' },
  };
  const receipt = { spec: 'sva-er/1', agency: { publicKey: pub }, statement, statementSig: sig(canonical(statement)), entries: [entry] };
  return { receipt, deliverable, pub };
}

const completion = (res) => res.checks.find((c) => c.name === 'mission completion entry present');

test('a receipt without a score verifies and never prints "score undefined" (2.0.0 did)', async () => {
  const { receipt, deliverable, pub } = await mint();
  const res = await verifyReceipt(receipt, { deliverable, expectedPublicKeys: pub });
  assert.equal(res.ok, true, JSON.stringify(res.checks));
  assert.equal(res.merkleEncoding, 'rfc6962-bytes');
  assert.equal(completion(res).detail, '#1');
  assert.ok(!JSON.stringify(res).includes('undefined'));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ai-receipt-test-'));
  try {
    const f = path.join(dir, 'receipt.json');
    fs.writeFileSync(f, JSON.stringify(receipt));
    const out = execFileSync(process.execPath, [BIN, 'verify', f, '--key', pub], { encoding: 'utf8' });
    assert.ok(!out.includes('undefined'), out);
    assert.match(out, /OUTCOME: verified/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a receipt with a score still shows it', async () => {
  const { receipt, deliverable, pub } = await mint({ score: 0.92 });
  const res = await verifyReceipt(receipt, { deliverable, expectedPublicKeys: pub });
  assert.equal(res.ok, true);
  assert.equal(completion(res).detail, '#1, score 0.92');
  // A score of 0 is a score, not a missing one.
  const z = await mint({ score: 0 });
  assert.equal(completion(await verifyReceipt(z.receipt, { deliverable: z.deliverable, expectedPublicKeys: z.pub })).detail, '#1, score 0');
});

test('2.0.0 fixes stay intact: pinning, wrong key, small-order key', async () => {
  const { receipt, deliverable, pub } = await mint();
  assert.equal((await verifyReceipt(receipt, { deliverable })).outcome, 'integrity_only');
  assert.equal((await verifyReceipt(receipt, { deliverable, expectedPublicKeys: 'ab'.repeat(32) })).outcome, 'untrusted_signer');
  const so = '01' + '00'.repeat(31);
  const forged = structuredClone(receipt);
  forged.agency.publicKey = so;
  forged.statementSig = '01' + '00'.repeat(63);
  forged.entries.forEach((e) => { e.signer = so; e.sig = '01' + '00'.repeat(63); });
  const r = await verifyReceipt(forged, { deliverable, expectedPublicKeys: so });
  assert.equal(r.ok, false);
  assert.equal(r.outcome, 'rejected_malformed');
  const tampered = structuredClone(receipt);
  tampered.entries[0].data.resultHash = 'f'.repeat(64);
  assert.equal((await verifyReceipt(tampered, { deliverable, expectedPublicKeys: pub })).ok, false);
});
