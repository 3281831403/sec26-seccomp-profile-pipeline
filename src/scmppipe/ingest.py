"""Intake: read raw rows and raw probes field by field.

Contract
--------
``SCHEMA``
    Record fields, in order: ``('sid', 'image', 'scall', 'cap', 'args')``.
``FACETS``
    The queryable families: ``('image', 'scall', 'grp', 'argb')``.
``normalize_record(raw, meter=None) -> dict``
    Copied record with the keys in :data:`SCHEMA`; raises :class:`Rejected`.
``normalize_request(raw, meter=None) -> dict``
    Copied probe with ``rid``, ``facet``, ``key`` and ``want``.
``ingest_batch(rows, meter=None)`` / ``request_batch(requests, meter=None)``
    Split one batch into the rows that carry every field and the ones that do
    not, keeping the position of every refusal.

Cost model
----------
Every attempted row costs one ``ingest_ops`` unit per field in :data:`SCHEMA`
(``len(SCHEMA)``), whether it is kept or refused; a row that is not a mapping
at all costs the same.  Rejected rows never reach the index, so they cost
nothing to fold and add nothing to the stored state.
"""

from __future__ import annotations

import string

SCHEMA = ('sid', 'image', 'scall', 'cap', 'args')
FACETS = ('image', 'scall', 'grp', 'argb')
MAX_HEAD = 5
MAX_ID = 24
ID_FIELD = 'sid'

TOKEN_CHARS = frozenset(string.ascii_letters + string.digits + "_-")

# A record's ``args`` is the observed argument band index; values outside this
# range are not a band and are refused.
MIN_ARGS = 0
MAX_ARGS = 16

# Capability names the profile compiler knows how to emit.
CAPS = frozenset(("sys_admin", "net_raw", "sys_ptrace", "dac_read", "setuid", "mknod"))

# Capability groups and argument bands (kept here so intake can validate a
# probe key without importing the index module).
GROUPS = frozenset(("file", "mem", "net", "proc", "misc"))
BANDS = frozenset(("b0", "b1", "b2", "b3", "b4"))

# Probe ``want`` is the number of leading identifiers requested.
MIN_WANT = 1
MAX_WANT = MAX_HEAD


class Rejected(ValueError):
    """Raised when a raw row or a raw probe cannot be read."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _token(value):
    """True when ``value`` is a non-empty identifier token."""
    if not isinstance(value, str):
        return False
    value = value.strip()
    return bool(value) and len(value) <= MAX_ID and all(ch in TOKEN_CHARS for ch in value)


def _copy_row(raw, meter):
    if not isinstance(raw, dict):
        bump(meter, "ingest_ops", len(SCHEMA))
        raise Rejected("not-a-mapping")
    out = {}
    for name in SCHEMA:
        bump(meter, "ingest_ops")
        if name not in raw:
            raise Rejected("missing:" + name)
        value = raw[name]
        if name == "args":
            # ``bool`` is an ``int`` subclass; a band index is never one.
            if isinstance(value, bool) or not isinstance(value, int):
                raise Rejected("bad:args")
            if value < MIN_ARGS or value > MAX_ARGS:
                raise Rejected("range:args")
            out[name] = value
            continue
        if not isinstance(value, str):
            raise Rejected("bad:" + name)
        value = value.strip()
        if name == "sid":
            if not value or len(value) > MAX_ID or any(ch not in TOKEN_CHARS for ch in value):
                raise Rejected("bad:sid")
            out[name] = value
            continue
        value = value.lower()
        if not value or len(value) > MAX_ID or any(ch not in TOKEN_CHARS for ch in value):
            raise Rejected("bad:" + name)
        if name == "cap" and value not in CAPS:
            raise Rejected("unknown:cap")
        out[name] = value
    return out


def normalize_record(raw, meter=None):
    """Copy one raw row field by field, refusing anything out of shape."""
    return _copy_row(raw, meter)


def _copy_request(raw, meter):
    if not isinstance(raw, dict):
        bump(meter, "ingest_ops", len(SCHEMA))
        raise Rejected("not-a-mapping")
    bump(meter, "ingest_ops")
    for name in ("rid", "facet", "key", "want"):
        if name not in raw:
            raise Rejected("missing:" + name)
    rid = raw["rid"]
    if not _token(rid):
        raise Rejected("bad:rid")
    facet = raw["facet"]
    if not isinstance(facet, str) or facet.strip().lower() not in FACETS:
        raise Rejected("bad:facet")
    facet = facet.strip().lower()
    key = raw["key"]
    if not _token(key):
        raise Rejected("bad:key")
    key = key.strip().lower()
    if facet == "grp" and key not in GROUPS:
        raise Rejected("unknown:key")
    if facet == "argb" and key not in BANDS:
        raise Rejected("unknown:key")
    want = raw["want"]
    if isinstance(want, bool) or not isinstance(want, int):
        raise Rejected("bad:want")
    if want < MIN_WANT or want > MAX_WANT:
        raise Rejected("range:want")
    return {"rid": rid.strip(), "facet": facet, "key": key, "want": want}


def normalize_request(raw, meter=None):
    """Copy one raw probe field by field, refusing anything out of shape."""
    return _copy_request(raw, meter)


def ingest_batch(rows, meter=None):
    """Read a batch of rows, keeping the ones that carry every field."""
    accepted = []
    rejected = []
    for position, raw in enumerate(rows):
        try:
            accepted.append(_copy_row(raw, meter))
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
    return {"accepted": accepted, "rejected": rejected}


def request_batch(requests, meter=None):
    """Read a batch of probes, keeping the ones that carry every field."""
    accepted = []
    rejected = []
    seen = set()
    for position, raw in enumerate(requests):
        try:
            request = _copy_request(raw, meter)
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
            continue
        if request["rid"] in seen:
            rejected.append({"index": position, "reason": "duplicate:rid"})
            continue
        seen.add(request["rid"])
        accepted.append(request)
    return {"accepted": accepted, "rejected": rejected}
