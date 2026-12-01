#!/usr/bin/env python3
"""Keys made on the Mac (`metacomputer secrets mint`; SECURITY.md "Keys made on the Mac (mint)"): which kinds of key
this checkout's providers can make through their own APIs, and which file makes each.

A kind is made by an adapter in its provider's folder (providers/<name>/mint.py, a registered provider's: a folder isn't
loaded by being there), which the vault pins and runs itself (vault/Mint.swift). This program only reads the adapters'
declarations (their KINDS): it never runs an adapter, holds a credential or reaches a provider. No provider is named
here: each adapter says what it makes.

  mint.py kinds [--json]       every kind, its provider's folder and what it makes
  mint.py adapter KIND         the absolute path of the adapter that makes KIND (for `secrets mint setup`); exit 1
                               (and why, on stderr) when none does
"""
import json
import os
import re
import sys

LIB = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, LIB)
import strictargs  # noqa: E402

KIND = re.compile(r"^[a-z][a-z0-9-]{1,40}$")


def kinds():
    """{kind: (provider, adapter path, its declaration)} for every registered provider that brings mint.py."""
    from cloud import registry
    out = {}
    for name in registry.PROVIDERS:
        if not registry.has(name, "mint"):
            continue
        mod = registry.module(name, "mint")
        for kind, spec in sorted((getattr(mod, "KINDS", None) or {}).items()):
            if KIND.match(kind) and isinstance(spec, dict) and kind not in out:
                out[kind] = (name, os.path.realpath(os.path.join(registry.folder(name), "mint.py")), spec)
    return out


def main(argv):
    p = strictargs.expect(argv, ["kinds [--json]", "adapter KIND"], prog="mint.py", usage=__doc__)
    found = kinds()
    if p.form == 0:
        if p.opts.get("--json"):
            print(json.dumps({"kinds": [{"kind": k, "provider": n, "adapter": a, "label": s.get("label", ""),
                                         "target": s.get("target", ""), "expiry": bool(s.get("expiry")),
                                         "templates": bool(s.get("templates"))}
                                        for k, (n, a, s) in sorted(found.items())]}, indent=2))
            return 0
        if not found:
            print("No provider here makes keys.")
        for k, (n, _a, s) in sorted(found.items()):
            print(f"  {k}  {s.get('label', '')}; --for {s.get('target', '')} (providers/{n}/mint.py)")
        return 0
    kind = p.words[1]
    if kind not in found:
        print(f"mint.py: no provider here makes {kind!r} (metacomputer secrets mint --kinds lists them)", file=sys.stderr)
        return 1
    print(found[kind][1])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
