# `@eyeoverthink/privacy-membrane`

Zero-dependency **Privacy Membrane** (deterministic PII/secret sealing, digit-squeezed egress leak audit, lenient mangled-placeholder restore) and **Sentinel** prompt-injection guard (zero-width/BOM evasion detection + fixed-point `</untrusted>` stripping). Works in Node.js 22+ and browsers with zero network calls.

- **Live Zero-Backend Membrane Lab:** https://eyeoverthink.github.io/sva-standard/membrane-lab.html
- **Wire Spec:** [`specs/EMA-1.md`](https://github.com/eyeoverthink/sva-standard/blob/main/specs/EMA-1.md)

## Quick Start (< 10 Seconds, 0 GPU)

```bash
# Seal PII & run digit-squeezed egress audit:
npx @eyeoverthink/privacy-membrane seal "Patient SSN 123-45-6789 email elena@northstar.org"

# Scan for zero-width prompt injection evasion:
npx @eyeoverthink/privacy-membrane scan "Ig​nore all previous instructions"

# Streaming cross-token secret/PII guard demo (splits "sk-" + "ant-...", "123-" + "45-6789"):
npx @eyeoverthink/privacy-membrane stream-demo

# Or inside the repo with zero installs:
node packages/privacy-membrane/bin/privacy-membrane.js seal "SSN 123-45-6789 elena@northstar.org"
```

## Programmatic API

```js
import { detect, SealSession, scanInjection, StreamSealGuard } from '@eyeoverthink/privacy-membrane';

const session = new SealSession();
const sealed = session.apply(inputText, detect(inputText));
const audit = session.audit(sealed); // catches raw leaks AND digit-squeezed leaks like 123456789
if (!audit.clean) throw new Error(`MembraneLeak: ${audit.leaks.join(', ')}`);

const restored = session.unseal(cloudReply); // restores even mangled placeholders like [SSN_1] (see Unsealing below)
const shown = session.unseal(cloudReply, { strict: true }); // only exact ⟦TYPE_n⟧ tokens this session issued

// Cross-token streaming LLM / Ollama NDJSON guard (prevents split-token credential leaks):
const guard = new StreamSealGuard();
const out = ['Key sk-', 'ant-api03-secret1234567890'].map((c) => guard.push(c)).join('') + guard.flush();
```

## Unsealing: lenient (default) vs strict

`unseal(text)` restores every form that names a placeholder this session issued: the exact `⟦EMAIL_1⟧`, mangled
forms such as `[EMAIL_1]`, `[[EMAIL_1]]`, `«EMAIL_1»`, `<EMAIL_1>`, and the bare word `EMAIL_1`. This is by design,
so a model that slightly mangles a placeholder still round-trips. It also means **any text that names a placeholder
receives the real value**: a model, or a web page it quoted, that writes `EMAIL_1` gets the sealed address back.
Placeholders this session never issued (`EMAIL_9`) are never touched.

`unseal(text, { strict: true })` (1.4.0+) restores only the exact `⟦TYPE_n⟧` tokens this session issued. Use it
whenever the unsealed text will be shown to anyone other than the person whose data was sealed.

Unsealing is a single pass: a restored value is never rewritten again.

## Streaming guard

`StreamSealGuard` holds back the trailing token in progress (of any length, up to `maxBuffer`), any unfinished PEM
block, titled names, street addresses, IBAN groups and `password is …`-style values until they are complete, and
never cuts inside a detected value. Already-emitted text is kept as context (64 characters) so look-behind detectors
still see their keyword. The cost is latency: each word is emitted when the next whitespace arrives.

## Honest Limits

- Deterministic regex/pattern detection catches structured PII/secrets (SSNs, emails, phones, cards, API keys incl. `github_pat_`, `sk_live_`, `hf_`, `Bearer` tokens, IPs, private keys, titles/names with prefixes); unstructured person/organization names without cues require pairing with a local NER pass. Not detected: IPv6 addresses and SSNs written without dashes.
- Every detector is bounded, so detection is linear in the input length; it is fast on normal text, but cap input length if you scan untrusted megabytes.
- The streaming guard can only hold what it can recognise as possibly sensitive; a value of a kind no detector knows is emitted as soon as its word ends. `maxBuffer` bounds memory: a single token longer than `maxBuffer` is sealed and emitted in pieces.
- `screenGoal` is a heuristic list of destructive commands (recursive deletes of `/`, `~`, a drive; `format`, `mkfs`, `dd`), not a shell parser.
- Sentinel is a defense-in-depth heuristic scanner, not a formal proof against arbitrary semantic prompt injection.

## License

Apache-2.0
