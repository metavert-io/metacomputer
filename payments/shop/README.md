# Shop

Shopify's stores ask agents not to script their checkout forms (their `/agents.md`), so purchases there go through your
own Shop account instead: Shopify's MIT-licensed `shop` CLI, signed in with Shop's device sign-in, which you pin for the
vault in your own terminal. People's docs: [docs/payments.md](../../docs/payments.md#shopify-stores-your-own-shop-account).

## What's here

- `shop.py`: `metacomputer shop` (bin/metacomputer runs it): `status` and `login` run your own `shop` on the Mac;
  `complete` and `card` hand the request to the vault (`metacomputer secrets shop-complete|shop-card`), which runs only
  the CLI you pinned. Nothing of the CLI's answers is printed but fixed fields.
- `vault/`, compiled into the vault (scripts/build-vault.sh):
  - `ShopCommands.swift`: `mcomp-vault shop-complete` and `shop-card` (anyone, while unlocked), `shop-cli set|show` and
    `spend-resolve` (yours, in your own terminal); the pin (`ShopCLIPin`, which the vault's store holds as its
    `shop_cli`: vault/Store.swift): the runtime, the libraries it loads and every file of the package, each by its
    SHA-256, and the one sign-in file the CLI may use; Node's module hooks and the Seatbelt profile that confine it.
  - `ShopServer.swift`: the unlock process's `shop_complete` and `shop_card` requests: the pinned CLI run confined, a
    checkout read, approved, read again and completed only if it's still the one approved (its whole fingerprint, its
    terms: one payable total, one currency wherever it names one; the instrument offered), what Shop says it charged checked afterwards; a spend request's card read from the
    CLI's file straight into the vault.
  - `ShopProxy.swift`: the CLI's only network, a CONNECT proxy of the run's own to public hosts on 443.
  - `ShopRail.swift`: the rail's type (its forms, requests, help lines) and its selftest checks.
- `manifest.json`: what it is and reads, its commands, its route (`shop`: the audit log's and the spending record's), its
  words (lib/paykit/manifests.py).
- `tests/checks.py`: `shop.py`'s own checks with a stand-in Shop CLI and a stand-in `metacomputer secrets`
  (tests/test_payments.py runs it).

What a Shop purchase decides stays the core's (vault/PaymentServer.swift), and this folder calls it: which shop entry's
policy and caps hold it (`accountEntry`: the one named, the first, or the defaults, where every purchase asks, counted,
marked and settled like a stored entry; a `shop` entry is a kind of the vault's own secrets), the required audit sinks
(`requiredSinkProblem`, vault/Server.swift: before the approval, again right before the spending record and the
completion, and before a spend request's card is read), the unlock's own time (`lockingProblem`, `lockDeadline`:
nothing approved, counted or completed once the vault is locking, every run of the CLI ending with the unlock at the
latest and stopped once the vault starts locking, by vault/Guest.swift's runProcess, the instrument written only while
it's unlocked), the approval (`authorizePurchase`), the spending record
(`reserveAccountCompletion` and `reserveSpend`, before the CLI completes anything, with the completion's unresolved
marker), and settling what Shop charged (`settleAccountCompletion`: which outcomes settle and which keep the entry
blocked; `settleCompletion`, once per reservation; `spend-pending.jsonl`; `pendingSpendProblem` and `accountMarkers`,
which completions block a purchase while they aren't settled: the entry's own, the defaults' and a removed entry's;
`accountMarkerSelection` and `accountResolveCommand`, what `spend-resolve` settles: a name, `--shop-defaults` or
`--reservation ID`). This folder reads the checkout and what Shop says it charged, and `spend-resolve` only asks the
core which completions it settles.

## Its tests

- `python3 tests/test_payments.py`: this folder's shape, its manifest, `tests/checks.py`, and the lint.
- `python3 tests/test_vault_payments.py`: sections 9 (the pinned CLI, confined; a spend request's card) and 10 (Shop
  checkouts), and the selftest's proxy and exact-JSON lines. It uses a stand-in for Shopify's CLI and Node's own runtime.
