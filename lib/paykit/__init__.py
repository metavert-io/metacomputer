"""metacomputer's payment-rail framework: what shared code knows about the payment rails, read from their folders
(payments/<rail>/; payments/README.md) so no shared program names one.

    registry.py      the rails, an explicit list: each is a folder payments/<rail>/ (its manifest, its Swift for the
                     vault, its Python if it has any, its page, its tests)
    manifests.py     its manifest (payments/<rail>/manifest.json): what it is, the checkout signals it reads, its vault
                     commands, its words, its docs, its owners
    vault.py         what scripts/build-vault.sh compiles in: each registered rail's Swift files, and the registry as
                     Swift (`paymentRails`)

The rest of the framework is the vault's: vault/PaymentRails.swift (the interface the core calls: the PaymentRail
protocol and the dispatch through it) and the generic card-fill core it serves (vault/Payments.swift and
PaymentServer.swift: cards, caps and the spending record, approval per purchase, the agent card, typing into a
checkout). Works under any python3 (macOS's 3.9 included)."""
