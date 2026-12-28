# Payment rails

Each way to pay, and each check before paying, that isn't the vault's generic card fill is a folder here: Shop (`shop`),
AP2 mandates (`ap2`), Web Bot Auth (`web-bot-auth`) and merchants' rules for agents (`merchant-rules`). A pull request for
one rail should change that folder and little else: shared code never names a rail (a test fails when it does:
tests/test_payments.py), and each folder has its own reviewers (`.github/CODEOWNERS`).

The list of rails, what each reads and where its docs are: [docs/payments-rails.md](../docs/payments-rails.md) (made
from the manifests). How paying works, for people: [docs/payments.md](../docs/payments.md); what it promises:
SECURITY.md, "Paying for things".

## What a rail's folder holds

```
payments/<rail>/
  manifest.json        what it is (lib/paykit/manifests.py says each field): label, about, docs, owners (CODEOWNERS);
                       words (the words that name it, which no shared code may use); signals (the checkout signals it
                       reads); commands (the vault commands it adds); requests (the unlock process's requests its Swift
                       serves, never one of the core's); route (the word its purchases carry in the audit
                       log and the spending record, never one the core writes itself: card, element, keyboard); vault
                       (its Swift type, conforming to PaymentRail); cli and program
                       (the metacomputer command that runs its Python)
  vault/*.swift        its Swift, compiled into the vault (mcomp-vault) by scripts/build-vault.sh: its commands, the
                       unlock process's requests it serves, and its type (see The interface)
  *.py                 its Python, if it has any (`shop.py`: `metacomputer shop`, which bin/metacomputer runs)
  README.md            its page for contributors: what's where, how it meets the core, its tests
  tests/checks.py      its own checks: run(ctx) with ctx["bin"] a test build of the vault, ctx["tmp"] a folder of its
                       own and ctx["check"] (tests/test_payments.py runs every rail's); cases it reads beside it
```

The framework is `lib/paykit/` (the registry, the manifests, and `vault.py`, what the vault's build compiles in) and
`vault/PaymentRails.swift` (the interface the core calls, and the dispatch through the registry).

The core is the vault's own and stays there: vault/Payments.swift and vault/PaymentServer.swift hold the cards, the
caps and the spending record, the approval of each purchase (`authorizePurchase`), the agent card, and typing a card
into a checkout (`pay`). A rail's purchase goes through them: `authorizePurchase` asks (or an agent card's policy
allows), `reserveSpend` counts it before anything leaves the vault, `payFinish` records it. Where a decision of the
core's names a rail (the merchants' rules as the card fill's first step, which cards may sign a mandate and how often:
`mandateCardProblem`, `signedOnceProblem`; the entry a Shop purchase is held to, its completion's unresolved marker,
which markers hold it and its settling: `accountEntry`, `reserveAccountCompletion`, `accountMarkers`,
`accountMarkerSelection`, `settleAccountCompletion`), it stays in the core and the rail calls it: a rail's folder never
decides what a purchase is allowed.

## Adding a rail

1. Its folder, as above. Start from the closest one: one with a vault command and no request of its own is
   `merchant-rules`'s shape; one with unlock-process requests that go through the core's approval and spending record
   is `ap2`'s; one that runs a program of the user's, confined, is `shop`'s.
2. One line in `lib/paykit/registry.py` (`RAILS`: its order is the order of the Swift registry, the docs index and
   CODEOWNERS, nothing else).
3. `python3 scripts/gen-payments.py`: docs/payments-rails.md and CODEOWNERS' lines follow from the manifests.
4. A line in the CHANGELOG.

A rail that needs state sealed in the vault needs a field in the vault's store (vault/Store.swift) first: that's a
reviewed change to the core, as `wba`, `ap2_key` and `shop_cli` were. When the core's Swift uses a rail's by name (the
store's `wba` is a WebBotAuthKey, `shop_cli` a ShopCLIPin; the card fill's first step calls `merchantRules`), the vault
can't be built without that rail: it's listed in `lib/paykit/registry.py` NEEDED with its reason, and the build refuses
a registry without it, saying so, before the compiler would stop on a name it can't find (tests/test_payments.py works
out from the Swift what the core and each rail use, and fails when NEEDED says otherwise). Every other rail can be taken
out of the registry and the vault still builds.

## The interface

`vault/PaymentRails.swift`'s `PaymentRail` protocol: a rail is its type (an enum with static members, named in its
manifest's `vault`), and the core finds what it brings through the registry, never by its name:

- `argSpecs`: its commands' forms, as vault/ArgSpecs.swift declares them (`COMMAND`, `COMMAND SUB`), and
  `subcommandCommands`; `run(cmd, paths, argv)`: runs one, after runMain has checked the command line against its form.
- `ops` and `serve(server, op, req, who)`: the unlock process's requests it serves (its manifest's `requests`);
  `withdrawableOps`: those a requester may withdraw while they run; `lockedUses`: those whose refusal the rail's commands
  record while the vault is locked (`lockedUse`): such a record has no creation MAC, and one that isn't named here reads
  as a changed log; `successEvents`: the audit event a successful one records (`ap2_sign`: `payment.mandate`).
- `help`: its lines in `mcomp-vault help`, each in one of two places (your own terminal's commands, or those that work
  from anywhere while unlocked) with an order that places it among every rail's.
- `selftests`: its selftest checks, in groups, each with an order that places it in the payments' listing.

A rail's word is reached only where the core has none: a command or request the core has is the core's, a form whose
command is the core's is never taken, and a request the core serves (vault/Server.swift `coreOps`) is never a rail's to
serve, to make withdrawable, to record while locked or to give an event, whatever it declares; the build refuses a
manifest that names one, or two rails that name one request. tests/test_payments.py compares each rail's commands and
requests, as the vault evaluates them (a test build's `_payment_rails`), with its manifest's. A rail's Swift is the
vault's code all the same (it runs in the unlock process, with the unlocked vault): the vault's reviewers review it,
whoever owns its folder.

Rails may use the core's helpers (vault/Payments.swift's shared ones: `canonicalOriginOfURL`, `isLoopbackOrigin`,
`originAuthority`, `base64urlDecode`; `runPathProblem` for a program it pins) and each other's where one is built on the
other: the merchants' rules sign their requests with Web Bot Auth's headers.

The checks: `python3 tests/test_payments.py` (every folder's shape, the manifests, the vault's build and its source
hash, the generated files, a test build's forms, help and selftest, each rail's `tests/checks.py`, hostile manifests,
and no rail named in shared code), then the rail's own suites (its README says which). When payment code moves,
`python3 tests/test_payments_parity.py --old-ref REF` compares the vault's and the CLI's outputs, the audit log and the
AP2 mandates with REF's, byte for byte.

A manifest's values reach the vault's build (Swift), CODEOWNERS and the docs, so each is held to a whitelist of its
own (`lib/paykit/manifests.py` check: a Swift type's name, lowercase words, one line of printable text...) and written
for where it lands (`lib/gensafe.py`). `scripts/gen-payments.py` and `scripts/build-vault.sh` refuse a manifest that
fails, naming the rail and the field (tests/hostile_manifests.py tries each with what would break out of it), and the
build compiles only the registered rails' files: never through a link (`payments/`, a rail's folder, its manifest, its
`vault/` and each file are the repository's own, inside `payments/<rail>/`, before anything is read, hashed or
compiled), nor a file with a core file's name. Anything else in a rail's `vault/` stops the build, except what a Mac
or an editor leaves there and git doesn't track (`.DS_Store`, `Foo.swift~`, a swap file, what .gitignore names), which
is never compiled or hashed.
