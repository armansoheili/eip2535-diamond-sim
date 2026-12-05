# eip2535-diamond-sim

An EIP-2535 Diamond proxy simulator in pure Python — no dependencies.

A Diamond is a single proxy contract whose behaviour is assembled from
multiple implementation contracts ("facets"). Every external function is
identified by its 4-byte selector (the first four bytes of
`keccak256(signature)`); the diamond routes each call to the facet that
currently owns that selector. Facets are added, replaced or removed with a
single `diamondCut` transaction, which is how a Diamond upgrades without
redeploying or migrating storage.

## What it models

- **Routing** — `call(signature, *args)` dispatches on the selector to the
  facet that currently owns it; unknown selectors raise `KeyError` unless a
  fallback is registered with `set_fallback`.
- **`diamondCut`** — atomic, validated before anything is applied (a bad cut
  leaves the diamond untouched, like a reverted transaction):
  - `add` — every selector must be new (no collision with an existing facet).
  - `replace` — every selector must already exist (it moves to a new facet).
  - `remove` — every selector must exist and must not be immutable
    (`diamondCut` itself is immutable — a diamond that loses its upgrade
    function can never change again).
- **Diamond Loupe** — read-only routing introspection: `facet_address`,
  `facet_function_selectors`, `facet_addresses`, `facets`.
- **Selectors** — computed with a self-contained Keccak-256 implementation
  (verified against the empty-string and `"abc"` vectors, and the well-known
  selectors `transfer(address,uint256)` → `0xa9059cbb` and
  `diamondCut((address,uint8,bytes4[])[],address,bytes)` → `0x1f931c1c`).

## Quick start

```python
from diamond import Diamond, Facet

d = Diamond()
counter = Facet("Counter", {
    "increment()": lambda: ...,
    "count()": lambda: 42,
})
d.diamond_cut([("add", counter, ["increment()", "count()"])])
d.call("count()")   # 42

# Upgrade: swap the facet behind the same selectors, no redeploy.
counter_v2 = Facet("CounterV2", {"increment()": ..., "count()": ...,
                                 "reset()": ...})
d.diamond_cut([("replace", counter_v2, ["increment()", "count()"]),
               ("add", counter_v2, ["reset()"])])
```

## Run

```bash
python3 diamond.py            # demo: install, upgrade, remove, Loupe table
python3 diamond.py --test     # 42 doctests
```

## Files

- `diamond.py` — the whole simulator: Keccak-256, `selector`, `Facet`,
  `Diamond`, `DiamondCutError`, demo.
- `README.md` — this file.

## Reference

- [EIP-2535: Diamonds, Multi-Facet Proxy](https://eips.ethereum.org/EIPS/eip-2535)
