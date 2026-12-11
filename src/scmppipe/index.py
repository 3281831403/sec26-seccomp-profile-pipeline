"""Counters per family and value.

Contract
--------
``KINDS``
    Ordered tuple of the queryable families: ``('image', 'scall', 'grp', 'argb')``.
``key_of(kind, record) -> str``
    The value one canonical record contributes to one family.
``TOP``
    Number of leading identifiers a key keeps.
``Index.add(record, meter=None) -> None``
    Folds one canonical record into the counters.
``Index.examine(kind, value, meter=None) -> {"n": int, "top": [str, ...]}``
    Hit count and leading identifiers for that key.
``Index.entries() -> int`` / ``Index.keys() -> list``
    Number of stored keys and the key list.
``Index.dump() -> bytes`` / ``Index.load(data) -> Index``
    Order-independent encoding of the whole stored state.
"""

from __future__ import annotations

import zlib

KINDS = ('image', 'scall', 'grp', 'argb')
TOP = 5
HEADER = b"SCI2"
BUILD_KINDS = KINDS

GROUPS = {
    "openat": "file", "read": "file", "write": "file",
    "mmap": "mem", "mprotect": "mem",
    "socket": "net", "connect": "net",
    "execve": "proc", "clone": "proc", "mount": "proc",
}


def classify_group(scall):
    """Capability group of one system call."""
    return GROUPS.get(str(scall), "misc")


def classify_args(args):
    """Argument band of one observed call."""
    value = int(args)
    if value == 0:
        return "b0"
    if value <= 2:
        return "b1"
    if value <= 4:
        return "b2"
    if value <= 8:
        return "b3"
    return "b4"


DERIVE = {"grp": ("scall", classify_group), "argb": ("args", classify_args)}

_KIND_INDEX = {kind: position for position, kind in enumerate(KINDS)}


def key_of(kind, record):
    """Value a canonical record contributes to ``kind``."""
    rule = DERIVE.get(kind)
    if rule is not None:
        source, classify = rule
        return classify(record[source])
    return record[kind]


def _offer(top, rid):
    """Keep the leading identifiers, ascending."""
    top.append(rid)
    top.sort()
    if len(top) > TOP:
        del top[TOP:]


class Index:
    """Counters keyed by ``(family, value)``."""

    def __init__(self):
        self._stats = {}

    def add(self, record, meter=None):
        from .ingest import bump
        bump(meter, "index_ops", 4)
        for kind in BUILD_KINDS:
            value = key_of(kind, record)
            cell = self._stats.get((kind, value))
            if cell is None:
                cell = [0, []]
                self._stats[(kind, value)] = cell
            cell[0] += 1
            _offer(cell[1], record["sid"])

    def examine(self, kind, value, meter=None):
        cell = self._stats.get((kind, value))
        if cell is None:
            return {"n": 0, "top": []}
        return {"n": cell[0], "top": list(cell[1])}

    def entries(self):
        return len(self._stats)

    def keys(self):
        return sorted(self._stats, key=self._sort_key)

    @staticmethod
    def _sort_key(item):
        kind, value = item
        return (_KIND_INDEX.get(kind, len(KINDS)), str(value))

    def dump(self, meter=None):
        lines = []
        for (kind, value) in self.keys():
            n, top = self._stats[(kind, value)]
            lines.append("%s\t%s\t%d\t%s" % (kind, value, n, ",".join(top)))
        payload = "\n".join(lines).encode("utf-8")
        return HEADER + zlib.compress(payload, 9)

    @classmethod
    def load(cls, data):
        if not data.startswith(HEADER):
            raise ValueError("bad index header")
        payload = zlib.decompress(data[len(HEADER):]).decode("utf-8")
        instance = cls()
        if not payload:
            return instance
        for line in payload.split("\n"):
            kind, value, n, top = line.split("\t")
            instance._stats[(kind, value)] = [int(n), [rid for rid in top.split(",") if rid]]
        return instance
