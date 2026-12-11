"""Public acceptance checks for sec26-seccomp-profile-pipeline.

Every check builds a deterministic 调用 batch from a seed and compares the
delivered answers with the independently computed ones and with the published
budgets.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from corpus import (broken_requests, broken_rows, group_count, make_traces, wanted_answers,  # noqa: E402
                   quality)

import scmppipe  # noqa: E402

ACC_MIN = 0.98
QUERY_OPS_MAX = 221
BYTES_MAX = 1106
CACHE_CAPACITY = 40


def test_batch_accepts_and_refuses():
    feed, probes = make_traces(6101, 240, 120)
    broken = broken_rows(16)
    pipe = scmppipe.Pipeline()
    result = pipe.ingest(feed[:120] + broken + feed[120:])
    assert result["accepted"] == len(feed), "accepted %s of %d" % (result["accepted"], len(feed))
    assert result["rejected"] == len(broken), "refused %s of %d" % (
        result["rejected"], len(broken))
    summary = pipe.report()
    assert summary["dropped"] == len(broken)
    assert sum(summary["dropped_by_reason"].values()) == len(broken)
    assert summary["groups"] == group_count(feed)
    answers = pipe.query(probes)
    assert len(answers) == len(probes), "answered %d of %d" % (len(answers), len(probes))


def test_answers_exact_and_affordable():
    feed, probes = make_traces(6114, 240, 120)
    wanted = wanted_answers(feed, probes)
    out = scmppipe.run(feed, probes, wanted)
    _correct, accuracy = quality(out["answers"], wanted)
    summary = out["report"]
    assert accuracy >= ACC_MIN, "accuracy %.4f below %.2f" % (accuracy, ACC_MIN)
    assert summary["check_cost"] <= QUERY_OPS_MAX, "probe work %s above %d" % (
        summary["check_cost"], QUERY_OPS_MAX)


def test_snapshot_bounded_and_repeatable():
    feed, probes = make_traces(6127, 240, 120)
    wanted = wanted_answers(feed, probes)
    first = scmppipe.run(feed, probes, wanted)
    second = scmppipe.run(list(reversed(feed)), probes, wanted)
    assert first["snapshot"] == second["snapshot"], "the stored state depends on row order"
    assert first["report"]["bytes"] <= BYTES_MAX, "stored state %d bytes above %d" % (
        first["report"]["bytes"], BYTES_MAX)
    assert first["report"]["bytes"] == len(first["snapshot"])
    assert second["report"]["bytes"] == len(second["snapshot"])


def test_cache_bounded_and_consistent():
    pipe = scmppipe.Pipeline()
    feed, probes = make_traces(6140, 240, 120)
    pipe.ingest(feed)
    pipe.query(probes)
    cached = pipe.cache.entries()
    assert cached, "the probe pass cached nothing"
    assert len(cached) <= CACHE_CAPACITY, "cache holds %d entries above %d" % (
        len(cached), CACHE_CAPACITY)
    for kind, value, n, top in cached:
        stat = pipe.index.examine(kind, value)
        assert (n, list(top)) == (stat["n"], list(stat["top"])), (
            "cached counters for %s=%s disagree with the index" % (kind, value))
    for position in range(200):
        pipe.cache.store("image", "x%03d" % position, {"n": position, "top": []})
    assert len(pipe.cache.entries()) <= CACHE_CAPACITY, "cache grew past its capacity"


def test_summary_complete_and_order_free():
    feed, probes = make_traces(6153, 240, 120)
    wanted = wanted_answers(feed, probes)
    forward = scmppipe.run(feed, probes, wanted)
    backward = scmppipe.run(feed, list(reversed(probes)), wanted)
    summary = forward["report"]
    for field in scmppipe.report.FIELDS:
        assert field in summary, "summary is missing %s" % field
    assert set(summary) == set(scmppipe.report.FIELDS), "summary carries extra names"
    assert summary["served"] == len(probes)
    assert summary["bytes"] == len(forward["snapshot"])
    first = {hit["rid"]: (int(hit["total"]), tuple(hit["head"])) for hit in forward["answers"]}
    second = {hit["rid"]: (int(hit["total"]), tuple(hit["head"])) for hit in backward["answers"]}
    assert first == second, "probe order changed the answers"
