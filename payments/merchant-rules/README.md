# Merchants' rules for agents

Before a card goes into a checkout, the vault reads what the merchant publishes for agents, from your Mac: its
`/agents.md` and its UCP profile (`/.well-known/ucp`). People's docs: [docs/payments.md](../../docs/payments.md#merchants-rules-for-agents).

## What's here

- `vault/MerchantRules.swift`, compiled into the vault (scripts/build-vault.sh): the reader (`merchantRules`: two GETs on
  the merchant's own site, no cookies, redirects only within it, 256 KiB at most, signed with Web Bot Auth when that's
  on), the parsers (`parseAgentsMD`, `parseUCPProfile`: only fixed rule names, handler ids of a fixed shape and yes/no
  answers come out, never the page's words; `understood` tells a file read from rules understood: a sentence about
  checkout, payment or agents that's neither a rule it knows nor plainly permissive as a whole (`permissiveClauses`, a
  few fixed forms with nothing after them, and nothing else beside them in their block; blocks and sentences by
  `rulesBlocks`: a blank line, a heading or a list item starts a block, a wrapped line carries its sentence on) makes them
  "can't tell"; so does any word in `rulesRestrictiveWords` anywhere in the file outside a rule it knows or a
  permissive form, any line that isn't a rule, a permissive form or one of `rulesNeutralLines`, an invisible character
  or a letter outside ASCII; and permissions that don't name buying, ordering, paying or checkout, `rulesCheckoutWords`,
  aren't checkout permission; a non-empty file needs one to read as allowed, and a question, a sentence ending in
  ":", ",", "...", "…" or a block-final ";", or "check out" with a thing after it is never one, and a part that
  is only punctuation once its mark is off (". . .") is kept, so the file is "can't tell"; past 256 KiB, `rulesMaxLines`
  or `rulesMaxSentences` a file is "can't tell", and a sentence past `rulesMaxPermission` is never a permission),
  `mcomp-vault merchant-rules` (anyone, no unlock: a site, or saved copies with
  `--file` and `--ucp-file`), and its selftest checks.
- `manifest.json`: what it is and reads, its command, its words (lib/paykit/manifests.py).
- `tests/checks.py`: `merchant-rules --file` on the cases in `tests/cases.json` (bans, handoffs, permission, and rules it
  can't read, like "Do not automate checkout." or a permission with a condition or a "but" after it: unclear), through a
  test build (tests/test_payments.py runs it).

A store writes these files, and the unlock process waits for the reader: a pattern here must not be able to read the same
words two ways (each repeat would double the time a sentence that doesn't match takes), and what it runs on is bounded.

What a purchase does with the rules is the core's, and stays in vault/PaymentServer.swift (`opPay`, its step 1): a ban or
a handoff refuses the card fill and names `metacomputer handoff`; rules it can't tell refuse an agent card and are named
in an asking card's question. That decision isn't this folder's to change.

## Its tests

- `python3 tests/test_payments.py`: this folder's shape, its manifest, `tests/checks.py`, and the lint.
- `python3 tests/test_vault_payments.py`: section 4 (a ban, buyer-only checkout, rules that can't be read whole), section
  15 (rules it can't read: an agent card refuses, an asking card's question says so) and the selftest's `agents.md:` and
  `UCP profile:` lines.
