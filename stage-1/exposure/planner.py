"""Stage 1 patch planner (exposure/planner.py)."""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Mapping, Sequence

Version = tuple[int, int, int]

_EXPLOITED_FACTOR = 10
_OVERDUE_FACTOR = 5


@dataclass(frozen=True)
class Advisory:
    advisory_id: str
    package: str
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
    packages: Mapping[str, Version]
    fix_by: Mapping[str, int]


@dataclass(frozen=True)
class Snapshot:
    deployments: Sequence[Deployment]
    advisories: Mapping[str, Sequence[Advisory]]
    releases: Mapping[str, Sequence[Version]]


def _inside(version: Version, ranges: tuple[tuple[Version | None, Version | None], ...]) -> bool:
    for introduced, fixed in ranges:
        if (introduced is None or version >= introduced) and (fixed is None or version < fixed):
            return True
    return False


def _weight(criticality: int, advisory: Advisory, day: int, fix_by: int) -> int:
    weight = criticality * advisory.severity
    if advisory.exploited_day is not None and advisory.exploited_day <= day:
        weight *= _EXPLOITED_FACTOR
    if day > fix_by:
        weight *= _OVERDUE_FACTOR
    return weight


def plan(snapshot: Snapshot, day: int, slots: int) -> list[tuple[str, str, Version]]:
    """Choose up to `slots` upgrades for `day` following the §14 starting policy."""
    if slots <= 0:
        return []

    by_id: dict[str, Advisory] = {}
    for adv_list in snapshot.advisories.values():
        for adv in adv_list:
            by_id[adv.advisory_id] = adv

    weekday = day % 7
    candidates: list[tuple[int, str, str, str, Version]] = []

    for dep in snapshot.deployments:
        if weekday not in dep.windows or not dep.fix_by:
            continue
        for adv_id, fix_by in dep.fix_by.items():
            adv = by_id.get(adv_id)
            if adv is None:
                continue
            running = dep.packages.get(adv.package)
            if running is None:
                continue
            releases = snapshot.releases.get(adv.package, ())
            start = bisect_right(releases, running)
            target: Version | None = None
            for idx in range(start, len(releases)):
                candidate_ver = releases[idx]
                if not _inside(candidate_ver, adv.ranges):
                    target = candidate_ver
                    break
            if target is None:
                continue
            w = _weight(dep.criticality, adv, day, fix_by)
            candidates.append((-w, dep.deployment_id, adv_id, adv.package, target))

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))

    upgrades: list[tuple[str, str, Version]] = []
    chosen_pairs: set[tuple[str, str]] = set()
    for _neg_w, dep_id, _adv_id, pkg, target in candidates:
        if len(upgrades) >= slots:
            break
        pair = (dep_id, pkg)
        if pair in chosen_pairs:
            continue
        chosen_pairs.add(pair)
        upgrades.append((dep_id, pkg, target))

    return upgrades
