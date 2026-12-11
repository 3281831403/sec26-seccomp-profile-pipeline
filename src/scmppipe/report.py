"""Reporting: fold answers and counters into one summary mapping.

Contract
--------
``FIELDS``
    The names a summary normally carries.
``build(answers, truth=None, metrics=None, nbytes=None, groups=None,
        stamp=None) -> dict``
    Build a short summary for ``answers``.
"""

from __future__ import annotations

from .ingest import bump

FIELDS = ('traces_seen', 'kept', 'dropped', 'dropped_by_reason', 'checks', 'served',
          'denied', 'matches', 'match_rate', 'parse_cost', 'fold_cost', 'check_cost',
          'lookups', 'reused', 'fresh', 'groups', 'stamp', 'bytes')

COUNTER_FIELDS = {
    'traces_seen': 'rows_seen',
    'kept': 'accepted',
    'dropped': 'rejected',
    'checks': 'requests_seen',
    'served': 'answered',
    'denied': 'refused',
    'parse_cost': 'ingest_ops',
    'fold_cost': 'index_ops',
    'check_cost': 'query_ops',
    'lookups': 'index_reads',
    'reused': 'cache_hits',
    'fresh': 'cache_misses',
}


def _match_count(answers, truth):
    """Answers that carry a truth and agree with it."""
    if not truth:
        return 0
    matches = 0
    for answer in answers:
        wanted = truth.get(answer["rid"])
        if wanted is None:
            continue
        if (int(answer["total"]) == int(wanted[0])
                and list(answer["head"]) == list(wanted[1])):
            matches += 1
    return matches


def build(answers, truth=None, metrics=None, nbytes=None, groups=None, stamp=None):
    """Build the operational summary for ``answers``."""
    metrics = metrics or {}
    answers = list(answers or ())
    summary = {}
    for name in FIELDS:
        counter = COUNTER_FIELDS.get(name)
        if counter is not None:
            summary[name] = int(metrics.get(counter, 0))
    reasons = metrics.get("dropped_by_reason") or {}
    summary["dropped_by_reason"] = {str(key): int(value) for key, value in reasons.items()}
    matches = _match_count(answers, truth)
    served = len(answers)
    summary["matches"] = matches
    summary["match_rate"] = (float(matches) / served) if served else 0.0
    summary["groups"] = int(groups if groups is not None else metrics.get("groups", 0))
    summary["stamp"] = int(stamp if stamp is not None else metrics.get("stamp", 0))
    summary["bytes"] = int(nbytes if nbytes is not None else metrics.get("bytes", 0))
    # Emit in FIELDS order regardless of the order the values were filled in.
    return {name: summary[name] for name in FIELDS}


def record_rejection(metrics, reason):
    """Account one refused row under its reason."""
    reasons = metrics.setdefault("dropped_by_reason", {})
    bump(reasons, reason)
