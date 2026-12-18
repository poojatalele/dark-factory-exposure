"""Plans for a burst of plan requests.

Requests are served one at a time, so a long queue of full plans would miss the
response time. Whether a plan obeys the rules depends on the fleet, the feed and
which deployments are eligible that day, not on the day itself; only its ranking
does. So a burst reuses the plan made for the same fleet and eligible
deployments, and tries the most critical few deployments before all of them.
"""
from dataclasses import replace

from .planner import Snapshot, plan

_FIRST_DEPLOYMENTS = 8
_SLOTS_PER_DEPLOYMENT = 16  # a generous guess, so that the first try often fills large plans


class BurstPlanner:
    def __init__(self):
        self._fleet = None
        self._made = {}  # (eligible ids and their acceptances, slots) -> upgrades

    def full_plan(self, fleet: Snapshot, snapshot: Snapshot, day: int, slots: int) -> list:
        """The planner's own plan, kept for a burst that may follow.

        `fleet` identifies the fleet and feed; `snapshot` is it as planned on `day`.
        """
        _, key = self._eligible(fleet, snapshot, day, slots)
        self._made[key] = plan(snapshot, day, slots)
        return self._made[key]

    def quick_plan(self, fleet: Snapshot, snapshot: Snapshot, day: int, slots: int) -> list:
        """A plan obeying the same rules, perhaps ranked for another day."""
        eligible, key = self._eligible(fleet, snapshot, day, slots)
        if key not in self._made:
            self._made[key] = self._make(snapshot, eligible, day, slots)
        return self._made[key]

    def _eligible(self, fleet: Snapshot, snapshot: Snapshot, day: int, slots: int):
        """The deployments a plan may upgrade, most critical first, and the cache key."""
        if fleet is not self._fleet:
            self._fleet, self._made = fleet, {}
        eligible = sorted(
            (d for d in snapshot.deployments
             if d.fix_by and day % 7 in d.windows
             and not any(start <= day <= until for start, until in d.frozen)),
            key=lambda d: (-d.criticality, d.deployment_id))
        key = tuple((d.deployment_id, frozenset(d.accepted)) for d in eligible)
        return eligible, (key, slots)

    @staticmethod
    def _make(snapshot: Snapshot, eligible: list, day: int, slots: int) -> list:
        """A plan that fills its slots from a few deployments is valid for them all."""
        size = max(_FIRST_DEPLOYMENTS, slots // _SLOTS_PER_DEPLOYMENT)
        if size < len(eligible):
            upgrades = plan(replace(snapshot, deployments=eligible[:size]), day, slots)
            if _slots_taken(upgrades) >= slots:
                return upgrades
        return plan(replace(snapshot, deployments=eligible), day, slots)


def _slots_taken(upgrades: list) -> int:
    """Each plain upgrade takes a slot; others share one per package and version."""
    plain = sum(package[0] == "plain" for _, package, _ in upgrades)
    return plain + len({(package, version) for _, package, version in upgrades
                        if package[0] != "plain"})
