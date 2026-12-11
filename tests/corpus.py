"""Deterministic syscall trace set for the public checks and the bench.

Everything is generated from one seed, so a check that names the same seed and
sizes sees exactly the same rows and probes.
"""

import random

IMAGES = ("builder", "runner", "proxy", "scanner", "cron",
          "agent", "probe", "cache", "store", "relay")
SCALLS = ("openat", "read", "write", "mmap", "mprotect", "socket",
          "connect", "execve", "clone", "mount")
CAPS = ("sys_admin", "net_raw", "sys_ptrace", "dac_read", "setuid", "mknod")
ARG_SIZES = (0, 1, 2, 3, 4, 6, 9)
GROUP_CODES = ("file", "mem", "net", "proc", "misc")
ARG_BANDS = ("b0", "b1", "b2", "b3", "b4")

FACETS = ("image", "scall", "grp", "argb")
FACET_POOLS = {"image": IMAGES, "scall": SCALLS, "grp": GROUP_CODES, "argb": ARG_BANDS}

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


def canonical(row):
    """Canonical form of one row, independent of the package under test."""
    return {
        "sid": row["sid"].strip(),
        "image": row["image"].strip().lower(),
        "scall": row["scall"].strip().lower(),
        "cap": row["cap"].strip().lower(),
        "args": int(row["args"]),
    }


def key_of(facet, record):
    """Value a canonical record contributes to one family."""
    if facet == "grp":
        return classify_group(record["scall"])
    if facet == "argb":
        return classify_args(record["args"])
    return record[facet]


def group_count(rows):
    """Distinct ``(family, value)`` cells a batch produces."""
    cells = set()
    for raw in rows:
        record = canonical(raw)
        for facet in FACETS:
            cells.add((facet, key_of(facet, record)))
    return len(cells)


def request_canonical(request):
    """Canonical form of one probe."""
    return {
        "rid": request["rid"].strip(),
        "facet": request["facet"].strip().lower(),
        "key": request["key"].strip().lower(),
        "want": int(request["want"]),
    }


def _buckets(rows):
    buckets = {facet: {} for facet in FACETS}
    for raw in rows:
        record = canonical(raw)
        for facet in FACETS:
            buckets[facet].setdefault(key_of(facet, record), []).append(record["sid"])
    for facet in FACETS:
        for key in buckets[facet]:
            buckets[facet][key].sort()
    return buckets


def wanted_answers(rows, requests):
    """Exact answer for every probe: ``rid -> (total, head)``."""
    buckets = _buckets(rows)
    out = {}
    for raw in requests:
        request = request_canonical(raw)
        ids = buckets[request["facet"]].get(request["key"], ())
        out[request["rid"]] = (len(ids), tuple(ids[:request["want"]]))
    return out


def quality(answers, truth):
    """Return ``(correct, accuracy)`` over the answers that carry a truth."""
    correct = 0
    seen = 0
    for answer in answers:
        wanted = truth.get(answer["rid"])
        if wanted is None:
            continue
        seen += 1
        if (int(answer["total"]) == int(wanted[0])
                and list(answer["head"]) == list(wanted[1])):
            correct += 1
    return correct, (float(correct) / seen if seen else 0.0)


def make_traces(seed, rows, requests, dirty=0.35, probe_dirty=0.25, focus=None):
    """Return ``(rows, probes)`` for one seed."""
    rnd = random.Random(seed)
    pools = dict(FACET_POOLS)
    if focus is not None:
        width = max(1, focus)
        pools["image"] = IMAGES[:width]
        pools["scall"] = SCALLS[:width]
    traces = []
    for position in range(rows):
        row = {
            "sid": "s%05d" % position,
            "image": IMAGES[rnd.randrange(len(IMAGES))],
            "scall": SCALLS[rnd.randrange(len(SCALLS))],
            "cap": CAPS[rnd.randrange(len(CAPS))],
            "args": ARG_SIZES[rnd.randrange(len(ARG_SIZES))],
        }
        if rnd.random() < dirty:
            shape = rnd.randrange(3)
            if shape == 0:
                row["image"] = row["image"].upper()
            elif shape == 1:
                row["scall"] = " " + row["scall"].upper() + " "
            else:
                row["cap"] = row["cap"].upper()
        traces.append(row)
    probes = []
    for position in range(requests):
        facet = FACETS[position % len(FACETS)]
        choices = pools[facet]
        key = choices[rnd.randrange(len(choices))]
        if rnd.random() < probe_dirty:
            key = " " + key.upper() + " "
        probes.append({
            "rid": "r%04d" % position,
            "facet": facet,
            "key": key,
            "want": 1 + position % 5,
        })
    return traces, probes


def broken_rows(count):
    """Rows a strict reader must refuse."""
    shapes = (
        lambda row: {name: value for name, value in row.items() if name != "image"},
        lambda row: dict(row, image="bad image!"),
        lambda row: dict(row, scall="open at"),
        lambda row: dict(row, cap="root_all"),
        lambda row: dict(row, args=65),
        lambda row: dict(row, args=-1),
        lambda row: dict(row, args="3"),
        lambda row: dict(row, sid="s 1"),
    )
    out = []
    for position in range(count):
        base = {"sid": "x%05d" % position, "image": IMAGES[0], "scall": SCALLS[0],
                "cap": CAPS[0], "args": 0}
        out.append(shapes[position % len(shapes)](base))
    return out


def broken_requests(count):
    """Probes a strict reader must refuse."""
    shapes = (
        lambda req: {name: value for name, value in req.items() if name != "facet"},
        lambda req: dict(req, facet="args"),
        lambda req: dict(req, want=0),
        lambda req: dict(req, want=6),
        lambda req: dict(req, want="3"),
        lambda req: dict(req, key=None),
        lambda req: {name: value for name, value in req.items() if name != "rid"},
        lambda req: dict(req, facet="grp", key="zzz"),
    )
    out = []
    for position in range(count):
        base = {"rid": "z%04d" % position, "facet": "image",
                "key": IMAGES[position % len(IMAGES)], "want": 3}
        out.append(shapes[position % len(shapes)](base))
    return out
