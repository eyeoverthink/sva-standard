# `@eyeoverthink/skill-crystallizer`

Zero-dependency, **zero-LLM** skill binder induction with leave-one-out cross-validation and positional wording gates. Induces deterministic argument extractors from positive + negative examples, routes matching fresh prompts in `< 1 ms` at **0 LLM calls**, and refuses near-miss traps (sales tax, tips, quantity and negation words, ambiguous rules).

- **Live Zero-Backend Skill Lab:** https://eyeoverthink.github.io/sva-standard/skill-lab.html

## Quick Start (< 10 Seconds, 0 GPU)

```bash
# Valid fresh task -> routed in <1 ms at 0 LLM calls (answer: 162):
npx @eyeoverthink/skill-crystallizer "A \$240 coat is 25% off, then an extra 10% off. What is the final price?"

# Near-miss sales-tax trap -> safely refused (routed: false):
npx @eyeoverthink/skill-crystallizer "A \$200 laptop is 20% off, then 8% sales tax is added. What is the final price?"

# Or inside the repo with zero installs:
node packages/skill-crystallizer/bin/skill-crystallizer.js
```

## Programmatic API

```js
import { induce, leaveOneOut, applySpec, explainApply, novelWording } from '@eyeoverthink/skill-crystallizer';

const { spec } = induce(positiveExamples, negativeExamples, skillSchema);
const cv = leaveOneOut(positiveExamples, negativeExamples, skillSchema);
const bound = applySpec(spec, freshTask);           // null when it refuses
const why = explainApply(spec, freshTask).refused;  // 'shape' | 'block-word' | 'context-block' | 'modifier' | 'ambiguous' | 'missing' | null
const novel = novelWording(positiveExamples, freshTask);
const safeToRoute = Boolean(bound && novel.length === 0);
```

## Refusals added in 1.3.0

- **Quantity and negation words.** A task that uses a word no positive example used from a fixed list of quantity
  words (`two`, `each`, `per`, `dozen`, `half`, `both`, …) or negations (`not`, `no`, `never`, `without`, `…n't`, …)
  is refused (`refused: 'modifier'`). 1.2.0 routed "Two $240 coats are each 25% off…" and answered 162 (correct: 324),
  and routed "A $240 coat is not 25% off…".
- **Ambiguous rules.** When two different rules reproduce every example (e.g. the examples all have d1 = d2, so
  "first %" and "second %" both fit), the spec records the second one in `spec.alternatives`, and a task on which the
  rules give different values is refused (`refused: 'ambiguous'`). 1.2.0 kept the first rule silently and bound
  "40% off, then 10% off" as `{d1: 0.4, d2: 0.4}`. Leave-one-out cannot detect this; check `spec.alternatives`.
- **Number parsing.** `$1,200` is one currency value (1200), and `€`, `£`, `¥` mark currency like `$`.

Specs induced by 1.2.0 (no `modifiers` field) still apply; they refuse every quantity or negation word.

## Honest Limits

- Proven on structured numeric/parameterized tasks where arguments appear explicitly as numbers/units in the prompt; open-ended prose synthesis and multi-hop symbolic algebra remain outside scope and should fall through to a verified agent loop.
- Deliberately conservative: unseen wording after numbers and in the question, quantity/negation words, and ambiguous rules trigger a refusal rather than risking silent misrouting. Words *before* a number are otherwise still not gated: an item noun is open vocabulary. Only the listed quantity and negation words are checked there, so other meaning-changing wording (e.g. "a $240 coat for two people") can still route.
- `leaveOneOut` induces once per example, so its cost grows with the square of the number of examples (about 1 s for 200).

## License

Apache-2.0
