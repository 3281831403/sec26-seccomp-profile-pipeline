"""Probe answering: turn probes into counted answers.

Contract
--------
``answer(index, cache, request, meter=None) -> {"rid": str, "total": int,
"head": [str, ...]}``
    One answer for one probe.
``answer_all(index, cache, requests, meter=None) -> [answer, ...]``
    One answer per probe, in input order.

Cost model
----------
Each probe costs one ``query_ops`` unit for the store lookup.  A probe whose
key is not in the store costs one more for the answer it builds and one
``index_reads`` unit for the single table read it needs; every later probe
with the same key is answered from the store.  Repeating a probe batch
therefore costs strictly less than the first pass.
"""

from __future__ import annotations

from .ingest import bump


def lookup(index, cache, kind, value, meter=None):
    """Return the counters for one key, reading the index only on a miss."""
    stat = cache.lookup(kind, value, meter)
    if stat is None:
        # A miss pays for folding the answer once; later probes are served
        # straight from the store and cost only the lookup.
        bump(meter, "query_ops")
        bump(meter, "index_reads")
        stat = index.examine(kind, value, meter)
        cache.store(kind, value, stat, meter)
    return stat


def answer(index, cache, request, meter=None):
    """Answer one probe from the store, reading the table only on a miss."""
    bump(meter, "query_ops")
    kind = request["facet"]
    value = request["key"]
    want = int(request["want"])
    stat = lookup(index, cache, kind, value, meter)
    total = int(stat["n"])
    head = list(stat["top"])[:want]
    return {"rid": request["rid"], "total": total, "head": head}


def answer_all(index, cache, requests, meter=None):
    """Answer every probe in input order."""
    return [answer(index, cache, request, meter) for request in requests]
