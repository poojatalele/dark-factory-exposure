"""A cheaper plan for a burst of plan requests.

Requests are served one at a time, so a long queue of full plans would miss the
response time. This runs the planner on the most critical deployments only,
widening until the slots are filled: a plan that fills its slots satisfies the
rules for the whole fleet, and one that cannot has seen every deployment.
"""
from dataclasses import replace

from .planner import Snapshot, plan

_FIRST_DEPLOYMENTS = 8
_SLOTS_PER_DEPLOYMENT = 16  # a generous guess, so that large plans widen little


def burst_plan(snapshot: Snapshot, day: int, slots: int) -> list:
    """Like `plan`, but weighing only as many deployments as the slots need."""
    eligible = sorted(
        (d for d in snapshot.deployments
         if d.fix_by and day % 7 in d.windows
         and not any(start <= day <= until for start, until in d.frozen)),
        key=lambda d: (-d.criticality, d.deployment_id))
    size = max(_FIRST_DEPLOYMENTS, slots // _SLOTS_PER_DEPLOYMENT)
    while True:
        upgrades = plan(replace(snapshot, deployments=eligible[:size]), day, slots)
        if size >= len(eligible) or _slots_taken(upgrades) >= slots:
            return upgrades
        size *= 2


def _slots_taken(upgrades: list) -> int:
    """Each plain upgrade takes a slot; others share one per package and version."""
    plain = sum(package[0] == "plain" for _, package, _ in upgrades)
    return plain + len({(package, version) for _, package, version in upgrades
                        if package[0] != "plain"})
