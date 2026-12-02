# Web Bot Auth

An Ed25519 key, made and sealed in the vault, whose directory you host at your own site: when you turn it on, the vault's
requests to merchants (their rules for agents: payments/merchant-rules/) and `wba sign`'s carry an HTTP Message
Signature (RFC 9421) naming that directory. It's off until you turn it on. People's docs:
[docs/payments.md](../../docs/payments.md#web-bot-auth).

## What's here

- `vault/WebBotAuth.swift`, compiled into the vault (scripts/build-vault.sh): the key (`WebBotAuthKey`, which the vault's
  store holds as its `wba`: vault/Store.swift), its thumbprint, the signature base and headers, its key directory,
  `mcomp-vault wba` (`init`, `on` and `off` in your own terminal; `status`, `directory [--headers]` and `sign` while
  unlocked), the unlock process's `wba` request, and its selftest checks (RFC 9421's Ed25519 example, RFC 8037's
  thumbprint).
- `manifest.json`: what it is, its command, its words (lib/paykit/manifests.py).
- `tests/checks.py`: its selftest lines, and its commands' refusals with no vault (tests/test_payments.py runs it).

## Its tests

- `python3 tests/test_payments.py`: this folder's shape, its manifest, `tests/checks.py`, and the lint.
- `python3 tests/test_vault_payments.py`: section 12 (off until you turn it on; then the vault's requests to merchants are
  signed).
