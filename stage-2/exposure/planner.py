"""Stage 2 patch planner (exposure/planner.py) — starting policy (§14 + Stage 2)."""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

PackageKey = tuple[str, str]
Version = Any

_EXPLOITED_FACTOR = 10
_OVERDUE_FACTOR = 5


@dataclass(frozen=True)
class Advisory:
    advisory_id: str
    package: PackageKey
    ranges: tuple[tuple[Version | None, Version | None], ...]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None


@dataclass(frozen=True)
class Deployment:
    deployment_id: str
    criticality: int
    windows: frozenset[int]
    packages: Mapping[PackageKey, Version]
    fix_by: Mapping[str, int]
    frozen: tuple[tuple[int, int], ...] = ()


@dataclass(frozen=True)
class Snapshot:
    deployments: Sequence[Deployment]
    advisories: Mapping[PackageKey, Sequence[Advisory]]
    releases: Mapping[PackageKey, Sequence[Version]]


def _inside(version: Version, ranges: tuple[tuple[Version | None, Version | None], ...]) -> bool:
    return any(
        (intro is None or version >= intro) and (fixed is None or version < fixed)
        for intro, fixed in ranges
    )


def _is_frozen(deployment: Deployment, day: int) -> bool:
    return any(start <= day <= end for start, end in deployment.frozen)


def plan(snapshot: Snapshot, day: int, slots: int) -> list[tuple[str, PackageKey, Version]]:
    """Choose upgrades for `day` obeying Stage 2 rules (starting policy)."""
    if slots <= 0:
        return []

    by_id: dict[str, Advisory] = {}
    for adv_list in snapshot.advisories.values():
        for adv in adv_list:
            by_id[adv.advisory_id] = adv

    weekday = day % 7
    candidates: list[tuple[int, int, str, str, Deployment, Advisory]] = []
    for dep in snapshot.deployments:
        if weekday not in dep.windows or _is_frozen(dep, day) or not dep.fix_by:
            continue
        for adv_id, fix_by in dep.fix_by.items():
            adv = by_id.get(adv_id)
            if adv is None or adv.package not in dep.packages:
                continue
            weight = dep.criticality * adv.severity
            if adv.exploited_day is not None and adv.exploited_day <= day:
                weight *= _EXPLOITED_FACTOR
            if day > fix_by:
                weight *= _OVERDUE_FACTOR
            candidates.append((-weight, fix_by, dep.deployment_id, adv.advisory_id, dep, adv))

    candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3]))

    upgrades: list[tuple[str, PackageKey, Version]] = []
    chosen_pkgs: set[tuple[str, PackageKey]] = set()
    shared_keys: set[tuple[PackageKey, Version]] = set()
    slots_used = 0

    for _, _, dep_id, _, dep, adv in candidates:
        pkg = adv.package
        if (dep_id, pkg) in chosen_pkgs:
            continue
        running = dep.packages[pkg]
        releases = snapshot.releases.get(pkg, ())
        start = bisect_right(releases, running)
        if start >= len(releases):
            continue
        is_shared_eco = pkg[0] != "plain"
        for cand in releases[start:]:
            if _inside(cand, adv.ranges):
                continue
            cost = 0 if (is_shared_eco and (pkg, cand) in shared_keys) else 1
            if slots_used + cost <= slots:
                upgrades.append((dep_id, pkg, cand))
                chosen_pkgs.add((dep_id, pkg))
                if is_shared_eco:
                    shared_keys.add((pkg, cand))
                slots_used += cost
                break

    return upgrades
