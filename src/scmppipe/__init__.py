"""seccomp profile compilation.

Records are observed system calls grouped by image.  A call is
folded into a capability group, so a profile can be probed by group
without naming every call."""

from . import cache, index, ingest, pipeline, query, report
from .pipeline import Pipeline, run

__all__ = ["Pipeline", "run", "cache", "index", "ingest", "pipeline", "query", "report"]
