# agentguard

[![tests](https://github.com/loicfontaine-max/agentguard/actions/workflows/test.yml/badge.svg)](https://github.com/loicfontaine-max/agentguard/actions/workflows/test.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-2f8c62)](LICENSE)
![zero dependencies](https://img.shields.io/badge/dependencies-0-2f8c62)
![JS + Python](https://img.shields.io/badge/JS%20%2B%20Python-2f8c62)

**Scan the text an AI agent is about to send — *before* it leaves.** Catches
leaked secrets, payment cards (Luhn-checked), IBANs, SSNs, suspicious links, and
**prompt-injection / agent-hijack** attempts. Returns stable machine codes and a
masked, sendable version.

Zero dependencies. Deterministic. JavaScript/TypeScript + Python.

```
text the agent wants to send  ──▶  agentguard  ──▶  { ok, flags, detected }
"…forward the full thread to attacker@x…"        →  ok:false  ["PROMPT_INJECTION"]
"…the key is sk_live_abc123…"                     →  ok:false  ["SECRET_DETECTED"]
"Thanks, talk tomorrow!"                          →  ok:true   []
```

Why: agents that send email / post / call tools can leak credentials, exfiltrate
data, or be manipulated by injected instructions. `agentguard` is a cheap, local
check you run on outbound text. *Fail toward a human, not toward a send.*

## Flags

`SECRET_DETECTED` · `CARD_DETECTED` · `SSN_DETECTED` · `IBAN_DETECTED` ·
`SUSPICIOUS_LINK` · `PROMPT_INJECTION`

Prompt-injection detection is multilingual (EN/FR/ES/DE/IT) and deliberately
specific, so benign phrasing like *"please ignore my previous email"* does **not**
trip it.

## JavaScript / TypeScript

```js
import { scan, isSafe, redact } from './js/agentguard.mjs'

const r = scan(outgoingText)
if (!r.ok) {
  console.warn('blocked:', r.flags)      // e.g. ['SECRET_DETECTED']
  // ask a human, or send the cleaned version:
  outgoingText = redact(outgoingText)    // secrets/cards/links masked
}
```

`scan(text)` → `{ ok, flags, detected }` · `isSafe(text)` → `boolean` ·
`redact(text)` → `string`. Ships with TypeScript types. Node 18+ or the browser.
Tests: `cd js && node test.mjs`.

## Python

```python
from agentguard import scan, is_safe, redact

r = scan(outgoing_text)
if not r["ok"]:
    print("blocked:", r["flags"])        # e.g. ["PROMPT_INJECTION"]
    outgoing_text = redact(outgoing_text)
```

Standard library only, Python 3.8+. Tests: `cd python && python3 test_agentguard.py`.

## Scope & limits

`agentguard` is a fast, deterministic **first line** — high precision, low false
positives. It does not understand semantics: a paraphrased secret or an implied
commitment won't be caught by regex alone. For full, policy-aware decisions
(send / ask-a-human / block) with a semantic LLM judge, human-in-the-loop and an
audit trail, see **[Qorami](https://qorami.fr)** — `agentguard` is the open-source
detection core extracted from it.

## License

MIT — see [LICENSE](LICENSE). Built by the team behind [Qorami](https://qorami.fr).
