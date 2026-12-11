"""Store in front of the index.

Contract
--------
``Cache(index, capacity=DEFAULT_CAPACITY)``
    Store of per-key counters bound to one index.
``lookup(kind, value, meter=None) -> {"n": int, "top": [str, ...]} | None``
    The stored counters, or ``None`` when the entry is absent.
``store(kind, value, stat, meter=None) -> None``
    Stores ``stat``; the least recently used entry leaves when full.
``peek(kind, value) -> dict | None``
    Reads without touching counters or metrics.
``clear() -> None``
``entries() -> [(kind, value, n, [rid, ...]), ...]``
    Live entries.
``dump() -> bytes``
    Order-independent encoding of :meth:`entries`.
"""

from __future__ import annotations

import zlib

from .ingest import bump

DEFAULT_CAPACITY = 40
HEADER = b"SCC2"
KIND_ORDER = ('image', 'scall', 'grp', 'argb')
_KIND_INDEX = {kind: position for position, kind in enumerate(KIND_ORDER)}


class Cache:
    """Least-recently-used front store of per-key counters."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(0, int(capacity))
        self._items = {}  # (kind, value) -> {"n": int, "top": [str, ...]}

    @property
    def capacity(self):
        return self._capacity

    def lookup(self, kind, value, meter=None):
        slot = self._items.get((kind, value))
        if slot is None:
            bump(meter, "cache_misses")
            return None
        bump(meter, "cache_hits")
        # Mark as most recently used.
        del self._items[(kind, value)]
        self._items[(kind, value)] = slot
        return slot

    def store(self, kind, value, stat, meter=None):
        if self._capacity <= 0:
            return
        key = (kind, value)
        if key in self._items:
            del self._items[key]
        elif len(self._items) >= self._capacity:
            oldest = next(iter(self._items))
            del self._items[oldest]
        self._items[key] = {"n": int(stat["n"]), "top": list(stat.get("top", ()))}

    def peek(self, kind, value):
        return self._items.get((kind, value))

    def clear(self):
        self._items.clear()

    def entries(self):
        return [(kind, value, slot["n"], list(slot["top"]))
                for (kind, value), slot in self._items.items()]

    def dump(self, meter=None):
        ordered = sorted(self._items.items(),
                         key=lambda item: (_KIND_INDEX.get(item[0][0], len(KIND_ORDER)),
                                           str(item[0][1])))
        lines = []
        for (kind, value), slot in ordered:
            lines.append("%s\t%s\t%d\t%s" % (kind, value, slot["n"], ",".join(slot["top"])))
        payload = "\n".join(lines).encode("utf-8")
        return HEADER + zlib.compress(payload, 9)

    @classmethod
    def load_entries(cls, data, index=None, capacity=DEFAULT_CAPACITY):
        if not data.startswith(HEADER):
            raise ValueError("bad cache header")
        payload = zlib.decompress(data[len(HEADER):]).decode("utf-8")
        instance = cls(index, capacity)
        if not payload:
            return instance
        for line in payload.split("\n"):
            kind, value, n, top = line.split("\t")
            instance._items[(kind, value)] = {
                "n": int(n), "top": [rid for rid in top.split(",") if rid]}
        return instance
