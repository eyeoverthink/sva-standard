#!/usr/bin/env node
import fs from 'node:fs';
import { verifyReceipt } from '../receipt-verify.js';

const args = process.argv.slice(2);
const positional = [];
const keys = [];
let allowUnpinned = false;

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--key' && args[i + 1]) {
    keys.push(args[++i]);
  } else if (args[i] === '--allow-unpinned') {
    allowUnpinned = true;
  } else {
    positional.push(args[i]);
  }
}

const [cmd, file, deliverableFile] = positional;
if (cmd !== 'verify' || !file) {
  console.error('usage: ai-receipt verify <receipt.json> [deliverable.txt] [--key <hex>] [--allow-unpinned]');
  process.exit(2);
}

const receipt = JSON.parse(fs.readFileSync(file, 'utf8'));
const deliverable = deliverableFile ? fs.readFileSync(deliverableFile, 'utf8') : null;
const res = await verifyReceipt(receipt, {
  deliverable,
  expectedPublicKeys: keys.length > 0 ? keys : null,
  allowUnpinned,
});
for (const c of res.checks) console.log(`${c.ok ? 'PASS' : 'FAIL'}  ${c.name}${c.detail ? ` (${c.detail})` : ''}`);
console.log(`\nOUTCOME: ${res.outcome} | trust=${res.trust ?? 'n/a'} | merkle=${res.merkleEncoding ?? 'n/a'} | deliverable=${res.deliverable} | clock=${res.clock}`);
process.exit(res.ok ? 0 : 1);
