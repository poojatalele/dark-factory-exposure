"""Optimized Stage 1 patch planner (exposure/planner.py)."""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
import math
from typing import Mapping, Sequence

Version = tuple[int, int, int]

_EXPLOITED_FACTOR = 10
_OVERDUE_FACTOR = 5
_HORIZON = 7
_REF_MULT = 0.85
_TAIL_WEIGHT = 0.5
_DECAY_STEP = math.exp(-0.1)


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


def _current_weight(criticality: int, adv: Advisory, day: int, fix_by: int | None) -> int:
    weight = criticality * adv.severity
    if adv.exploited_day is not None and adv.exploited_day <= day:
        weight *= _EXPLOITED_FACTOR
    if fix_by is not None and day > fix_by:
        weight *= _OVERDUE_FACTOR
    return weight


def _choose_target(
    dep: Deployment,
    pkg: str,
    running: Version,
    open_list: list[tuple[Advisory, int]],
    all_pkg_advs: Sequence[Advisory],
    releases: Sequence[Version],
    day: int,
) -> tuple[Version, list[tuple[Advisory, int]]] | None:
    start = bisect_right(releases, running)
    if start >= len(releases):
        return None

    open_ids = {adv.advisory_id for adv, _ in open_list}
    other_advs = [adv for adv in all_pkg_advs if adv.advisory_id not in open_ids]

    newest = releases[-1]
    if not any(_inside(newest, adv.ranges) for adv, _ in open_list) and not any(
        _inside(newest, adv.ranges) for adv in other_advs
    ):
        return newest, open_list

    best_target: Version | None = None
    best_net: float | None = None
    for idx in range(len(releases) - 1, start - 1, -1):
        cand = releases[idx]
        closed_now = [(adv, fb) for adv, fb in open_list if not _inside(cand, adv.ranges)]
        if not closed_now:
            continue
        gain = float(sum(_current_weight(dep.criticality, adv, day, fb) for adv, fb in closed_now))
        for adv in other_advs:
            if _inside(cand, adv.ranges):
                gain -= _current_weight(dep.criticality, adv, day, None)
        if best_net is None or gain > best_net:
            best_net = gain
            best_target = cand

    if best_target is None:
        return None
    closed = [(adv, fb) for adv, fb in open_list if not _inside(best_target, adv.ranges)]
    return best_target, closed


def plan(snapshot: Snapshot, day: int, slots: int) -> list[tuple[str, str, Version]]:
    """Choose up to `slots` upgrades for `day` (pure, deterministic, never mutates snapshot)."""
    if slots <= 0:
        return []

    by_id: dict[str, Advisory] = {}
    for adv_list in snapshot.advisories.values():
        for adv in adv_list:
            by_id[adv.advisory_id] = adv

    weekday = day % 7
    items: list[tuple[float, int, str, str, Version]] = []

    for dep in snapshot.deployments:
        if weekday not in dep.windows or not dep.fix_by:
            continue

        gap = 1
        while gap <= 7 and ((day + gap) % 7) not in dep.windows:
            gap += 1

        by_pkg: dict[str, list[tuple[Advisory, int]]] = {}
        for adv_id, fb in dep.fix_by.items():
            adv = by_id.get(adv_id)
            if adv is not None and adv.package in dep.packages:
                by_pkg.setdefault(adv.package, []).append((adv, fb))

        for pkg, open_list in by_pkg.items():
            releases = snapshot.releases.get(pkg, ())
            chosen = _choose_target(
                dep,
                pkg,
                dep.packages[pkg],
                open_list,
                snapshot.advisories.get(pkg, ()),
                releases,
                day,
            )
            if chosen is None:
                continue
            target, closed = chosen

            h_max = gap if gap > _HORIZON else _HORIZON
            gap_sum = 0.0
            h_sum = 0.0
            for adv, fb in closed:
                base = dep.criticality * adv.severity
                p = adv.likelihood / 1000.0
                if adv.exploited_day is not None and adv.exploited_day <= day:
                    for dt in range(h_max):
                        wt = base * _EXPLOITED_FACTOR * (_OVERDUE_FACTOR if day + dt > fb else 1)
                        if dt < gap:
                            gap_sum += wt
                        if dt < _HORIZON:
                            h_sum += wt
                elif p > 0.0:
                    age0 = max(0, day - adv.published_day)
                    e0 = math.exp(-age0 * 0.1)
                    s0 = max(1e-9, 1.0 - p * (1.0 - e0))
                    inv_s0 = p / s0
                    e_cur = e0
                    for dt in range(h_max):
                        p_by_t = inv_s0 * (e0 - e_cur)
                        if p_by_t < 0.0:
                            p_by_t = 0.0
                        elif p_by_t > 1.0:
                            p_by_t = 1.0
                        exp_f = 1.0 + 9.0 * p_by_t
                        ov = _OVERDUE_FACTOR if day + dt > fb else 1
                        wt = base * exp_f * ov
                        if dt < gap:
                            gap_sum += wt
                        if dt < _HORIZON:
                            h_sum += wt
                        e_cur *= _DECAY_STEP
                else:
                    for dt in range(h_max):
                        wt = base * (_OVERDUE_FACTOR if day + dt > fb else 1)
                        if dt < gap:
                            gap_sum += wt
                        if dt < _HORIZON:
                            h_sum += wt

            eff_rate = (1.0 - _TAIL_WEIGHT) * (gap_sum / gap) + _TAIL_WEIGHT * (h_sum / _HORIZON)
            items.append((eff_rate, gap, dep.deployment_id, pkg, target))

    if len(items) <= slots:
        items.sort(key=lambda item: (-item[0], item[2], item[3]))
        return [(item[2], item[3], item[4]) for item in items]

    by_rate = sorted(items, key=lambda item: (-item[0], item[2], item[3]))
    ref_rate = by_rate[slots - 1][0] * _REF_MULT

    def score_key(item: tuple[float, int, str, str, Version]) -> tuple[float, str, str]:
        eff_rate, gap, dep_id, pkg, _ = item
        diff = eff_rate - ref_rate
        if diff > 0.0:
            return -(gap * diff), dep_id, pkg
        return -diff, dep_id, pkg

    items.sort(key=score_key)
    return [(item[2], item[3], item[4]) for item in items[:slots]]
