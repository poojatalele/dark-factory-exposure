"""A cheap plan for a burst of plan requests.

The planner takes some tens of milliseconds at full volume, and requests are
served one at a time, so a long queue of them would miss the response time.
This plan obeys rules 3 and 4 of the specification but does not weigh risk: it
serves deployments by criticality and stops as soon as the slots are filled.
"""
from .planner import Snapshot, Version


def _outside(version: Version, advisory) -> bool:
    return all((low is not None and version < low) or (high is not None and version >= high)
               for low, high in advisory.ranges)


def _target(running: Version, releases, advisories, open_ids):
    """The newest release clear of every advisory, else the newest closing an open one."""
    newer = [release for release in reversed(releases) if release > running]
    for release in newer:
        if all(_outside(release, advisory) for advisory in advisories):
            return release
    still_open = [advisory for advisory in advisories if advisory.advisory_id in open_ids]
    for release in newer:
        if any(_outside(release, advisory) for advisory in still_open):
            return release
    return None


def quick_plan(snapshot: Snapshot, day: int, slots: int) -> list:
    """Up to `slots` upgrades as (deployment_id, package, version)."""
    upgrades = []
    for deployment in sorted(snapshot.deployments,
                             key=lambda d: (-d.criticality, d.deployment_id)):
        if day % 7 not in deployment.windows or not deployment.fix_by:
            continue
        for package, running in sorted(deployment.packages.items()):
            if len(upgrades) >= slots:
                return upgrades
            advisories = snapshot.advisories.get(package, ())
            open_ids = {a.advisory_id for a in advisories if a.advisory_id in deployment.fix_by}
            if not open_ids:
                continue
            target = _target(running, snapshot.releases.get(package, ()), advisories, open_ids)
            if target is not None:
                upgrades.append((deployment.deployment_id, package, target))
    return upgrades
