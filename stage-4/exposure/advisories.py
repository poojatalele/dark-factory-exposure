"""An advisory over time.

Its revisions are `{"flagged": day or None, "events": [[day, seq, ranges,
severity], ...]}`: one event for the publication, one for each amendment, and a
last one without ranges for a withdrawal.
"""
from bisect import bisect_right
from functools import lru_cache

from .versions import parse

_DAY, _SEQ, RANGES, SEVERITY = range(4)


@lru_cache(maxsize=200_000)
def _inside(ecosystem: str, version: str, bounds: tuple) -> bool:
    value = parse(ecosystem, version)
    return any((low is None or value >= parse(ecosystem, low))
               and (high is None or value < parse(ecosystem, high))
               for low, high in bounds)


def covers(ecosystem: str, version, ranges) -> bool:
    """Whether a running version (or None) is inside ranges (or None)."""
    if version is None or ranges is None:
        return False
    return _inside(ecosystem, version, tuple((r["introduced"], r["fixed"]) for r in ranges))


def event_at(events: list, day: int):
    """The event in force at the end of `day`, or None before publication."""
    position = bisect_right(events, day, key=lambda event: event[_DAY])
    return events[position - 1] if position else None
