"""Reporting: fold answers and counters into one summary mapping.

Contract
--------
``FIELDS``
    The names a summary normally carries.
``build(answers, truth=None, metrics=None) -> dict``
    Build a short summary for ``answers``.
"""

from __future__ import annotations

import hashlib

FIELDS = ('traces_seen', 'kept', 'dropped', 'dropped_by_reason', 'checks', 'served', 'denied', 'matches', 'match_rate', 'parse_cost', 'fold_cost', 'check_cost', 'lookups', 'reused', 'fresh', 'groups', 'stamp', 'bytes')


def build(answers, truth=None, metrics=None):
    """Build the operational summary for ``answers``."""
    metrics = metrics or {}
    return {
        "traces_seen": len(answers),
        "kept": int(metrics.get("accepted", 0)),
        "reused": int(metrics.get("cache_hits", 0)),
        "fresh": int(metrics.get("cache_misses", 0)),
        "stamp": 1,
        "bytes": 0,
    }
