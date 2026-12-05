"""EIP-2535 Diamond proxy simulator in pure Python.

A Diamond is a single proxy contract whose behaviour is assembled from
multiple implementation contracts ("facets").  Every external function is
identified by its 4-byte selector (the first four bytes of
``keccak256(signature)``); the diamond routes each call to the facet that
currently owns that selector.  Facets are added, replaced or removed with a
single ``diamondCut`` transaction, which is how a Diamond upgrades without
redeploying or migrating storage.

This module is a faithful off-chain model of the routing rules in
EIP-2535 (plus the Diamond Loupe read helpers):

* ``diamondCut`` validates every cut before applying any of them:
  - Add: every selector must be new (no collision with an existing facet).
  - Replace: every selector must already exist (it moves to a new facet).
  - Remove: every selector must exist and must not be immutable
    (``diamondCut`` itself is immutable -- a diamond that loses its upgrade
    function can never change again).
* ``call`` dispatches on the selector and raises ``KeyError`` for unknown
  selectors, unless a fallback facet is registered.
* Loupe helpers (``facet_addresses``, ``facet_function_selectors``,
  ``facet_address``) expose the current routing table.

Selectors are computed with a self-contained Keccak-256 (no dependencies).

>>> selector("transfer(address,uint256)")
'0xa9059cbb'
>>> selector("diamondCut((address,uint8,bytes4[])[],address,bytes)")
'0x1f931c1c'
"""

__all__ = [
    "keccak256",
    "selector",
    "Facet",
    "Diamond",
    "DiamondCutError",
]

# ---------------------------------------------------------------------------
# Self-contained Keccak-256 (FIPS 202 padding would use 0x06; Ethereum's
# Keccak-256 uses the original 0x01 domain separator).
# ---------------------------------------------------------------------------

_MASK = (1 << 64) - 1

_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

_ROTL = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
         27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]
_PILN = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
         15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]


def _rotl(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK


def _keccak_f(state):
    for rc in _KECCAK_RC:
        # Theta
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15]
             ^ state[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        # Rho and Pi
        t = state[1]
        for i in range(24):
            j = _PILN[i]
            state[j], t = _rotl(t, _ROTL[i]), state[j]
        # Chi
        for y in range(5):
            row = state[5 * y:5 * y + 5]
            for x in range(5):
                state[5 * y + x] ^= (~row[(x + 1) % 5]) & row[(x + 2) % 5]
        # Iota
        state[0] ^= rc
    return state


def keccak256(data):
    """Keccak-256 digest of *data* (bytes) as raw bytes.

    >>> keccak256(b"").hex()
    'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
    >>> keccak256(b"abc").hex()
    '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'
    """
    state = [0] * 25
    rate = 136  # bytes per block for Keccak-256
    data = bytearray(data)
    # pad10*1 with the Keccak (0x01) domain separator
    data.append(0x01)
    while len(data) % rate:
        data.append(0x00)
    data[-1] |= 0x80
    for off in range(0, len(data), rate):
        block = data[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _keccak_f(state)
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


def selector(signature):
    """4-byte function selector of a Solidity signature, as a hex string.

    >>> selector("transfer(address,uint256)")
    '0xa9059cbb'
    >>> selector("balanceOf(address)")
    '0x70a08231'
    """
    return "0x" + keccak256(signature.encode())[:4].hex()


class DiamondCutError(ValueError):
    """Raised when a diamondCut violates an EIP-2535 rule."""


class Facet:
    """One implementation contract: a name plus its functions.

    Functions are plain callables keyed by their Solidity signature, e.g.
    ``"increment()"``.  A facet is just a namespace -- the diamond owns the
    routing table; a facet never knows which selectors it serves.
    """

    def __init__(self, name, functions):
        self.name = name
        self.functions = dict(functions)

    def selectors(self):
        """``{selector: signature}`` for every function of this facet."""
        return {selector(sig): sig for sig in self.functions}


class Diamond:
    """An EIP-2535 Diamond proxy: selector -> facet routing plus diamondCut.

    The diamond starts empty.  ``diamondCut`` installs facets; ``call``
    dispatches a call by signature to whichever facet currently owns it.

    >>> d = Diamond()
    >>> counter = Facet("Counter", {
    ...     "increment()": lambda: d._state.__setitem__("n", d._state.get("n", 0) + 1),
    ...     "count()": lambda: d._state.get("n", 0),
    ... })
    >>> d.diamond_cut([("add", counter, ["increment()", "count()"])])
    [('add', 'Counter', ['increment()', 'count()'])]
    >>> d.call("increment()")
    >>> d.call("increment()")
    >>> d.call("count()")
    2
    """

    # diamondCut's own selector can never be removed: a diamond without it
    # could never upgrade again.
    DIAMOND_CUT_SIG = "diamondCut((address,uint8,bytes4[])[],address,bytes)"

    def __init__(self):
        self._routes = {}          # selector -> (facet name, signature)
        self._facets = {}          # facet name -> Facet
        self._immutable = {selector(self.DIAMOND_CUT_SIG)}
        self._state = {}           # shared diamond storage (facets see it)
        self.events = []           # audit log of applied cuts

    # -- diamondCut ------------------------------------------------------

    def diamond_cut(self, cuts):
        """Apply a list of facet cuts atomically.

        Each cut is ``(action, facet, signatures)`` with action one of
        ``"add"``, ``"replace"`` or ``"remove"``.  Every cut is validated
        before any of them is applied, so a bad cut leaves the diamond
        untouched (like a reverted transaction).

        Returns the list of applied cuts as ``(action, facet, [sigs])``.

        >>> d = Diamond()
        >>> a = Facet("A", {"f()": lambda: "a"})
        >>> b = Facet("B", {"f()": lambda: "b", "g()": lambda: "g"})
        >>> d.diamond_cut([("add", a, ["f()"])])
        [('add', 'A', ['f()'])]
        >>> d.call("f()")
        'a'
        >>> d.diamond_cut([("add", b, ["f()"])])
        Traceback (most recent call last):
        ...
        DiamondCutError: selector 0x... already exists (add f())
        >>> d.call("f()")  # failed cut changed nothing
        'a'
        >>> d.diamond_cut([("replace", b, ["f()"])])
        [('replace', 'B', ['f()'])]
        >>> d.call("f()")
        'b'
        >>> d.diamond_cut([("remove", b, ["f()"])])
        [('remove', 'B', ['f()'])]
        >>> d.call("f()")
        Traceback (most recent call last):
        ...
        KeyError: 'no facet for selector 0x...'
        """
        # Validate everything first (atomicity).
        for action, facet, sigs in cuts:
            if action not in ("add", "replace", "remove"):
                raise DiamondCutError("unknown action %r" % (action,))
            for sig in sigs:
                sel = selector(sig)
                if action == "add" and sel in self._routes:
                    raise DiamondCutError(
                        "selector %s already exists (add %s)" % (sel, sig))
                if action in ("replace", "remove") and sel not in self._routes:
                    raise DiamondCutError(
                        "selector %s does not exist (%s %s)"
                        % (sel, action, sig))
                if action == "remove" and sel in self._immutable:
                    raise DiamondCutError(
                        "selector %s is immutable (remove %s)" % (sel, sig))
        # Apply.
        applied = []
        for action, facet, sigs in cuts:
            if action in ("add", "replace"):
                self._facets[facet.name] = facet
            for sig in sigs:
                sel = selector(sig)
                if action == "remove":
                    del self._routes[sel]
                else:
                    self._routes[sel] = (facet.name, sig)
            applied.append((action, facet.name, list(sigs)))
        self.events.extend(applied)
        return applied

    # -- calls ------------------------------------------------------------

    def call(self, signature, *args, **kwargs):
        """Dispatch a call by signature to the owning facet.

        >>> d = Diamond()
        >>> d.call("count()")
        Traceback (most recent call last):
        ...
        KeyError: 'no facet for selector 0x...'
        """
        sel = selector(signature)
        route = self._routes.get(sel)
        if route is None:
            if self._fallback is not None:
                return self._fallback(signature, *args, **kwargs)
            raise KeyError("no facet for selector %s" % sel)
        facet_name, sig = route
        return self._facets[facet_name].functions[sig](*args, **kwargs)

    _fallback = None

    def set_fallback(self, fn):
        """Register a fallback called as ``fn(signature, *args, **kwargs)``
        for selectors no facet owns (``None`` clears it).

        >>> d = Diamond()
        >>> d.set_fallback(lambda sig, *a: "fallback:" + sig)
        >>> d.call("unknown()")
        'fallback:unknown()'
        """
        self._fallback = fn

    # -- Diamond Loupe (read-only routing introspection) -----------------

    def facet_address(self, signature):
        """Name of the facet owning *signature*, or ``None``.

        >>> d = Diamond()
        >>> a = Facet("A", {"f()": lambda: 1})
        >>> d.diamond_cut([("add", a, ["f()"])])
        [('add', 'A', ['f()'])]
        >>> d.facet_address("f()")
        'A'
        >>> d.facet_address("g()") is None
        True
        """
        route = self._routes.get(selector(signature))
        return route[0] if route else None

    def facet_function_selectors(self, facet_name):
        """Sorted selectors served by *facet_name* (empty if unknown).

        >>> d = Diamond()
        >>> a = Facet("A", {"f()": lambda: 1, "g()": lambda: 2})
        >>> d.diamond_cut([("add", a, ["f()", "g()"])])
        [('add', 'A', ['f()', 'g()'])]
        >>> d.facet_function_selectors("A") == sorted(
        ...     [selector("f()"), selector("g()")])
        True
        """
        return sorted(sel for sel, (name, _sig) in self._routes.items()
                      if name == facet_name)

    def facet_addresses(self):
        """Sorted names of facets currently serving at least one selector.

        >>> d = Diamond()
        >>> a = Facet("A", {"f()": lambda: 1})
        >>> b = Facet("B", {"g()": lambda: 2})
        >>> d.diamond_cut([("add", a, ["f()"]), ("add", b, ["g()"])])
        [('add', 'A', ['f()']), ('add', 'B', ['g()'])]
        >>> d.facet_addresses()
        ['A', 'B']
        """
        return sorted({name for name, _sig in self._routes.values()})

    def facets(self):
        """``{facet name: sorted [signatures]}`` for the whole diamond."""
        out = {}
        for _sel, (name, sig) in self._routes.items():
            out.setdefault(name, []).append(sig)
        return {name: sorted(sigs) for name, sigs in out.items()}


def demo():
    """Build a diamond, upgrade it, and show the routing table evolve."""
    d = Diamond()
    state = {"count": 0, "greeting": "hello"}

    counter_v1 = Facet("CounterV1", {
        "increment()": lambda: state.__setitem__(
            "count", state["count"] + 1),
        "count()": lambda: state["count"],
    })
    greeter = Facet("Greeter", {
        "setGreeting(string)": lambda s: state.__setitem__("greeting", s),
        "greet()": lambda: state["greeting"],
    })
    print("== install CounterV1 + Greeter ==")
    d.diamond_cut([("add", counter_v1, ["increment()", "count()"]),
                   ("add", greeter, ["setGreeting(string)", "greet()"])])
    d.call("increment()")
    d.call("increment()")
    print("count:", d.call("count()"))
    print("greet:", d.call("greet()"))

    print("== upgrade CounterV1 -> CounterV2 (adds reset) ==")
    counter_v2 = Facet("CounterV2", {
        "increment()": lambda: state.__setitem__(
            "count", state["count"] + 1),
        "count()": lambda: state["count"],
        "reset()": lambda: state.__setitem__("count", 0),
    })
    d.diamond_cut([("replace", counter_v2,
                    ["increment()", "count()"]),
                   ("add", counter_v2, ["reset()"])])
    d.call("reset()")
    print("count after reset:", d.call("count()"))

    print("== remove Greeter ==")
    d.diamond_cut([("remove", greeter, ["setGreeting(string)", "greet()"])])
    try:
        d.call("greet()")
    except KeyError as e:
        print("greet() now reverts:", e)

    print("== routing table (Loupe) ==")
    for name, sigs in sorted(d.facets().items()):
        print(" ", name, "->", ", ".join(sigs))
    print("== audit log: %d diamondCut(s) applied ==" % len(d.events))


if __name__ == "__main__":
    import sys
    if "--test" in sys.argv:
        import doctest
        failures, tests = doctest.testmod(
            verbose=False, optionflags=doctest.ELLIPSIS)
        print("doctests: %d passed, %d failed" % (tests - failures, failures))
        sys.exit(1 if failures else 0)
    demo()
