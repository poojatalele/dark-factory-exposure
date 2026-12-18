"""A cheap plan for a burst of plan requests.

The planner takes some tens of milliseconds at full volume, and requests are
served one at a time, so a long queue of them would miss the response time.
This plan obeys rules 3 and 4 of the specification but does not weigh risk: it
fills the slots serving deployments by criticality, then adds the upgrades that
share a slot already taken.
"""
from bisect import bisect_left
from functools import lru_cache

from .planner import Snapshot

_UNBOUNDED = (float("inf"),)  # above every version


def _newest_outside(releases, ranges):
    """The newest release inside none of the (introduced, fixed) ranges, or None."""
    index = len(releases) - 1
    for low, high in sorted(ranges, key=lambda r: r[1] or _UNBOUNDED, reverse=True):
        if index < 0:
            break
        newest = releases[index]
        if (low is None or newest >= low) and (high is None or newest < high):
            index = -1 if low is None else bisect_left(releases, low) - 1
    return releases[index] if index >= 0 else None


def _outside(version, advisory) -> bool:
    return all((low is not None and version < low) or (high is not None and version >= high)
               for low, high in advisory.ranges)


def quick_plan(snapshot: Snapshot, day: int, slots: int) -> list:
    """Up to `slots` upgrades as (deployment_id, package, version)."""
    by_id = {a.advisory_id: a for found in snapshot.advisories.values() for a in found}

    @lru_cache(maxsize=None)
    def clear_of_all(package):
        ranges = [r for a in snapshot.advisories.get(package, ()) for r in a.ranges]
        return _newest_outside(snapshot.releases.get(package, ()), ranges)

    @lru_cache(maxsize=None)
    def closing(advisory_id):
        advisory = by_id[advisory_id]
        return _newest_outside(snapshot.releases.get(advisory.package, ()), advisory.ranges)

    upgrades = []
    used, chosen = 0, {}  # slots taken; package -> versions already paid for
    for deployment in sorted(snapshot.deployments,
                             key=lambda d: (-d.criticality, d.deployment_id)):
        if day % 7 not in deployment.windows or any(
                start <= day <= until for start, until in deployment.frozen):
            continue
        open_by_package = {}
        for advisory_id in deployment.fix_by:
            open_by_package.setdefault(by_id[advisory_id].package, []).append(advisory_id)
        for package, open_ids in sorted(open_by_package.items()):
            running = deployment.packages[package]
            shared = package[0] != "plain"
            # Prefer a release that opens nothing; else the newest that closes something.
            target = clear_of_all(package)
            if target is None or target <= running:
                target = max(filter(None, map(closing, open_ids)), default=None)
            if target is None or target <= running:
                continue
            paid = chosen.setdefault(package, set())
            if not (shared and target in paid):
                if used < slots:
                    used += 1
                    paid.add(target)
                else:
                    # Full: only a version that already has a slot is free.
                    target = next((v for v in sorted(paid, reverse=True) if shared and v > running
                                   and any(_outside(v, by_id[i]) for i in open_ids)), None)
                    if target is None:
                        continue
            upgrades.append((deployment.deployment_id, package, target))
    return upgrades
