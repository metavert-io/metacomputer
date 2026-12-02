# AP2 mandates

The Agent Payments Protocol (google-agentic-commerce/AP2): a merchant gives the agent a signed checkout JWT, and the
vault, as the user's trusted surface, signs a checkout mandate and a payment mandate for it (RFC 9901 SD-JWTs, ES256)
with a P-256 key that never leaves the vault, once the purchase is approved. People's docs:
[docs/payments.md](../../docs/payments.md#ap2-mandates).

## What's here

- `vault/AP2.swift`, compiled into the vault (scripts/build-vault.sh): the key and its JWK, the checkout JWT's reader
  (held to fixed shapes: one payable total in whole minor units of a supported currency, its merchant, its id, exp, nbf
  and aud; a field named twice at any depth refused), the SD-JWT mandates, and `mcomp-vault ap2` (`init` in your own
  terminal; `key` and `sign` while unlocked).
- `vault/AP2Rail.swift`: the unlock process's `ap2_key` and `ap2_sign` requests, the rail's type (its forms, requests,
  help lines, the `payment.mandate` event a signed one records) and its selftest checks (a mandate's form and
  signature, and the checkouts it refuses).
- `manifest.json`: what it is and reads, its command, its route (`ap2`: the audit log's and the spending record's), its
  words (lib/paykit/manifests.py).
- `tests/checks.py`: its selftest lines, and its commands' refusals with no vault (tests/test_payments.py runs it).

What a signing decides stays the core's (vault/PaymentServer.swift), and this folder calls it: which cards may sign
(`mandateCardProblem`: an agent card refuses, since the merchant's signature can't be verified here, and so do a card
limited to other sites and a single-use card), one signature per checkout (`signedOnceProblem`: a checkout whose tag
the spending record holds already is refused), the card's caps and the question (`authorizePurchase`), and the
spending record (`reserveSpend`: counted before anything is signed). This folder reads the checkout (its claim, its
site, its validity, its tag: the merchant, its site and the checkout's id) and makes and signs the mandates.

## Its tests

- `python3 tests/test_payments.py`: this folder's shape, its manifest, `tests/checks.py`, and the lint.
- `python3 tests/test_vault_payments.py`: section 11 (mandates verified with the vault's public key, their disclosures,
  the refusals; with `MCOMP_AP2_SDK_PYTHON` and `MCOMP_AP2_SDK_PATH`, AP2's own verifier too) and the selftest's `AP2`
  lines.
