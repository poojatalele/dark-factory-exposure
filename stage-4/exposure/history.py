"""What happened to one deployment: its scans, profiles and exposures.

An exposure is a span `[advisory_id, opened_day, end_day, known_from, known_to]`:
it holds from `opened_day` until the request on `end_day` that stopped it
(`None` while it holds). A late scan rewrites earlier days; the spans it
replaces are kept, marked with `known_to`, so that a read can still see what was
known before. `known_from` and `known_to` are the highest accepted day at the
time the span was made and replaced.

Spans, scans and profiles are the stored documents themselves.
"""
from bisect import bisect_right, insort

ADVISORY, OPENED, END, KNOWN_FROM, KNOWN_TO = range(5)
BEFORE_ALL_DAYS = -1  # the day of the profile a deployment starts with


def moment(scan: dict) -> tuple:
    """Scans are ordered by day, then by acceptance."""
    return scan["day"], scan["seq"]


class Timeline:
    def __init__(self):
        self.scans = []     # by moment
        self.profiles = []  # {"day", "criticality", "windows"}, by day
        self.open = {}      # advisory_id -> span holding now
        self.open_days = {}  # advisory_id -> opened_day of those, ready to copy
        # The latest opened_day and known_from any open span has had.
        self._newest_opened = self._newest_known = 0
        self._closed = []   # ended spans, by end day
        self._replaced = []

    def add_scan(self, scan: dict) -> None:
        insort(self.scans, scan, key=moment)

    def add_profile(self, profile: dict) -> None:
        if self.profiles and self.profiles[-1]["day"] == profile["day"]:
            self.profiles[-1] = profile
        else:
            self.profiles.append(profile)

    def add_span(self, span: list) -> None:
        if span[KNOWN_TO] is not None:
            self._replaced.append(span)
        elif span[END] is None:
            self.open[span[ADVISORY]] = span
            self.open_days[span[ADVISORY]] = span[OPENED]
            self._newest_opened = max(self._newest_opened, span[OPENED])
            self._newest_known = max(self._newest_known, span[KNOWN_FROM])
        else:
            insort(self._closed, span, key=lambda s: s[END])

    def close(self, advisory_id: str, day: int) -> list:
        span = self.open.pop(advisory_id)
        del self.open_days[advisory_id]
        span[END] = day
        self.add_span(span)
        return span

    def current_after(self, advisory_id: str, day: int) -> list:
        """The spans of the advisory, as known now, that had not ended by `day`."""
        found = [s for s in self._closed_after(day) if s[ADVISORY] == advisory_id]
        if advisory_id in self.open:
            found.append(self.open[advisory_id])
        return found

    def replace(self, span: list, known: int) -> None:
        """Keep the span only for reads of what was known before day `known`."""
        if span[END] is None:
            del self.open[span[ADVISORY]]
            del self.open_days[span[ADVISORY]]
        else:
            self._closed.remove(span)
        span[KNOWN_TO] = known
        self._replaced.append(span)

    def _closed_after(self, day: int) -> list:
        return self._closed[bisect_right(self._closed, day, key=lambda s: s[END]):]

    def scan_at(self, day: int, known=None, seq=float("inf")):
        """The last scan up to the moment, as known at the end of day `known`."""
        position = bisect_right(self.scans, (day, seq), key=moment)
        while position:
            position -= 1
            scan = self.scans[position]
            if known is None or scan["recorded"] <= known:
                return scan
        return None

    def scans_after(self, scan: dict) -> list:
        return self.scans[bisect_right(self.scans, moment(scan), key=moment):]

    def profile_at(self, day: int) -> dict:
        return self.profiles[bisect_right(self.profiles, day, key=lambda p: p["day"]) - 1]

    def open_at(self, day: int, known=None) -> dict:
        """{advisory_id: opened_day} at the end of `day`, as known then or now."""
        # A summary reads hundreds of thousands of these, so when every open
        # span is old enough they are copied without looking at each.
        if self._newest_opened <= day and (known is None or self._newest_known <= known):
            opened, spans = dict(self.open_days), self._closed_after(day)
        else:
            opened, spans = {}, [*self.open.values(), *self._closed_after(day)]
        if known is not None:
            spans = [s for s in spans if s[KNOWN_FROM] <= known]
            spans += [s for s in self._replaced
                      if s[KNOWN_FROM] <= known < s[KNOWN_TO]
                      and (s[END] is None or s[END] > day)]
        for span in spans:
            if span[OPENED] <= day:
                opened[span[ADVISORY]] = span[OPENED]
        return opened


def runs(moments, holds, opened) -> list:
    """The (opened_day, end_day) runs over `moments`, ordered (day, seq, change).

    `change` updates what `holds()` looks at; `opened` is the day since which it
    already held before the first moment, or None.
    """
    found = []
    for day, _, change in moments:
        change()
        if holds():
            opened = day if opened is None else opened
        elif opened is not None:
            if opened < day:
                found.append((opened, day))
            opened = None
    if opened is not None:
        found.append((opened, None))
    return found
