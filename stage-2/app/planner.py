"""Baseline planner: the stage-2 starting policy. Pure, no I/O.

Packages are (ecosystem, name) pairs and versions are comparable sort keys.
Upgrades of one non-plain package to one version share a slot; every plain
upgrade takes its own.
"""
from bisect import bisect_right

from .versions import in_ranges


def _weight(day, criticality, advisory, fix_by):
    exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
    return (criticality * advisory["severity"] * (10 if exploited else 1)
            * (5 if day > fix_by else 1))


def _ranked_exposures(day, deployments, advisories):
    ranked = []
    for dep in deployments:
        for exposure in dep["open"]:
            package = exposure["package"]
            if package in dep["packages"]:
                advisory = advisories[exposure["advisory_id"]]
                weight = _weight(day, dep["criticality"], advisory, exposure["fix_by"])
                ranked.append((-weight, dep["deployment_id"], exposure["advisory_id"], package,
                               dep["packages"][package]))
    ranked.sort(key=lambda item: item[:3])
    return ranked


def choose_upgrades(day, slots, deployments, releases, advisories):
    """Return [(deployment_id, (ecosystem, package), target key)]."""
    chosen = {}          # (deployment_id, package) -> target key
    shared_slots = set()  # (package, key) of non-plain upgrades already planned
    used = 0
    for _, dep_id, adv_id, package, running in _ranked_exposures(day, deployments, advisories):
        if (dep_id, package) in chosen:
            continue
        versions = releases.get(package, [])
        ranges = advisories[adv_id]["ranges"]
        for key in versions[bisect_right(versions, running):]:
            if in_ranges(key, ranges):
                continue
            joins_shared = package[0] != "plain" and (package, key) in shared_slots
            cost = 0 if joins_shared else 1
            if used + cost > slots:
                continue
            chosen[(dep_id, package)] = key
            used += cost
            if package[0] != "plain":
                shared_slots.add((package, key))
            break
    return [(dep_id, package, key) for (dep_id, package), key in chosen.items()]
