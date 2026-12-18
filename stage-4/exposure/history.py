"""What each deployment looked like at the end of earlier days.

One entry per deployment and day on which its scan, criticality or windows
changed: its state at the end of that day, and the exposures that closed on it.
Open exposures need no entry: one that was open at the end of a day is either
still open now or among those closed after that day.
"""
from bisect import bisect_right, insort

_STATE = ("criticality", "windows", "packages", "last_scan_day")
BEFORE_ALL_DAYS = -1


class History:
    def __init__(self):
        self.entries = {}   # "deployment_id/day" -> entry, as stored
        self._days = {}     # deployment_id -> days with an entry, ascending

    def index(self) -> None:
        """Rebuild the day lists after `entries` has been loaded."""
        for key in self.entries:
            deployment_id, _, day = key.rpartition("/")
            self._days.setdefault(deployment_id, []).append(int(day))
        for days in self._days.values():
            days.sort()

    def knows(self, deployment_id: str) -> bool:
        return deployment_id in self._days

    def record(self, deployment_id: str, day: int, deployment: dict, closed=()) -> str:
        """Note the deployment as it now stands on `day`; returns the entry's key."""
        key = f"{deployment_id}/{day}"
        earlier = self.entries.get(key)
        if earlier is None:
            insort(self._days.setdefault(deployment_id, []), day)
        entry = {name: deployment[name] for name in _STATE}
        entry["closed"] = (earlier["closed"] if earlier else []) + list(closed)
        self.entries[key] = entry
        return key

    def at(self, deployment_id: str, day: int, open_now: dict):
        """The entry in force at the end of `day` and {advisory_id: opened_day} then."""
        days = self._days[deployment_id]
        position = bisect_right(days, day)
        opened = {advisory_id: exposure["opened_day"]
                  for advisory_id, exposure in open_now.items()
                  if exposure["opened_day"] <= day}
        for later in days[position:]:
            for advisory_id, since in self.entries[f"{deployment_id}/{later}"]["closed"]:
                if since <= day:
                    opened[advisory_id] = since
        return self.entries[f"{deployment_id}/{days[position - 1]}"], opened
