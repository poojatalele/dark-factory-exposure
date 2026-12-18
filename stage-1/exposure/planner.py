"""Stage 1 patch planner (exposure/planner.py)."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass
import math
from typing import Mapping, Sequence

Version = tuple[int, int, int]

_EXPLOITED_FACTOR = 10
_OVERDUE_FACTOR = 5

# Lookahead horizon (days) used to smooth urgency across near-term fix_by deadlines
# and exploitation likelihood when comparing deployments with different maintenance gaps.
_HORIZON = 7
# Fraction of today's marginal slot rate used as the opportunity-cost baseline (ref_rate)
# when prioritizing rare-window deployments (gap > 1) whose rate exceeds the cutoff.
_REF_MULT = 0.85
# Blend weight between the steady-state _HORIZON average rate and the forced-wait avg_gap
# rate: eff_rate = (1 - _TAIL_WEIGHT) * avg_gap + _TAIL_WEIGHT * avg_horizon.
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


@dataclass(frozen=True)
class _PackageIndex:
    releases: Sequence[Version]
    bit_of: Mapping[str, int]
    adv_base: list[int]                    # severity * (10 if exploited <= day else 1)
    masks: list[int]                       # masks[i]: bitmask of advisories covering releases[i]
    suffix_and: list[int]                  # suffix_and[i]: advisories covering ALL releases[i:]
    by_loss: list[tuple[int, int, int]]    # (base_loss, -rel_idx, mask), sorted ascending


def _build_package_index(
    releases: Sequence[Version], advisories: Sequence[Advisory], day: int
) -> _PackageIndex:
    num_rel = len(releases)
    bit_of: dict[str, int] = {}
    adv_base: list[int] = []
    delta = [0] * (num_rel + 1)

    for bit_idx, adv in enumerate(advisories):
        bit_of[adv.advisory_id] = bit_idx
        exp = _EXPLOITED_FACTOR if (adv.exploited_day is not None and adv.exploited_day <= day) else 1
        adv_base.append(adv.severity * exp)
        if num_rel == 0:
            continue
        intervals: list[tuple[int, int]] = []
        for intro, fixed in adv.ranges:
            lo = 0 if intro is None else bisect_left(releases, intro)
            hi = num_rel if fixed is None else bisect_left(releases, fixed)
            if lo < hi:
                intervals.append((lo, hi))
        if not intervals:
            continue
        intervals.sort()
        cur_lo, cur_hi = intervals[0]
        for lo, hi in intervals[1:]:
            if lo <= cur_hi:
                if hi > cur_hi:
                    cur_hi = hi
            else:
                bit = 1 << bit_idx
                delta[cur_lo] ^= bit
                delta[cur_hi] ^= bit
                cur_lo, cur_hi = lo, hi
        bit = 1 << bit_idx
        delta[cur_lo] ^= bit
        delta[cur_hi] ^= bit

    masks = [0] * num_rel
    cur_mask = 0
    for idx in range(num_rel):
        cur_mask ^= delta[idx]
        masks[idx] = cur_mask

    suffix_and = [0] * num_rel
    by_loss: list[tuple[int, int, int]] = []
    seen_masks: set[int] = set()
    if num_rel > 0:
        running_and = masks[-1]
        for idx in range(num_rel - 1, -1, -1):
            m = masks[idx]
            running_and &= m
            suffix_and[idx] = running_and
            if m not in seen_masks:
                seen_masks.add(m)
                base_loss = 0
                rem = m
                while rem:
                    lsb = rem & -rem
                    base_loss += adv_base[lsb.bit_length() - 1]
                    rem ^= lsb
                by_loss.append((base_loss, -idx, m))
        by_loss.sort()

    return _PackageIndex(
        releases=releases,
        bit_of=bit_of,
        adv_base=adv_base,
        masks=masks,
        suffix_and=suffix_and,
        by_loss=by_loss,
    )


def _choose_target(
    pkg: str,
    running: Version,
    open_list: list[tuple[Advisory, int]],
    pkg_index: _PackageIndex,
    day: int,
    target_cache: dict[tuple[str, int, int, int], int],
) -> tuple[Version, list[tuple[Advisory, int]]] | None:
    releases = pkg_index.releases
    start = bisect_right(releases, running)
    if start >= len(releases):
        return None

    open_mask = 0
    overdue_mask = 0
    for adv, fb in open_list:
        bit_idx = pkg_index.bit_of.get(adv.advisory_id)
        if bit_idx is not None:
            bit = 1 << bit_idx
            open_mask |= bit
            if day > fb:
                overdue_mask |= bit

    unclosable = pkg_index.suffix_and[start] & open_mask
    if unclosable == open_mask:
        return None

    newest_mask = pkg_index.masks[-1]
    if (newest_mask & open_mask) == unclosable and (newest_mask & ~open_mask) == 0:
        closed = [
            (adv, fb)
            for adv, fb in open_list
            if not (newest_mask & (1 << pkg_index.bit_of[adv.advisory_id]))
        ]
        return releases[-1], closed

    cache_key = (pkg, start, open_mask, overdue_mask)
    best_idx = target_cache.get(cache_key)
    if best_idx is None:
        best_idx = -1
        best_loss: int | None = None
        adv_base = pkg_index.adv_base
        ov_factor = _OVERDUE_FACTOR - 1
        for base_loss, neg_idx, mask in pkg_index.by_loss:
            if best_loss is not None and base_loss > best_loss:
                break
            rel_idx = -neg_idx
            if rel_idx < start or (open_mask & ~mask) == 0:
                continue
            loss = base_loss
            if overdue_mask:
                ov_bits = overdue_mask & mask
                while ov_bits:
                    lsb = ov_bits & -ov_bits
                    loss += ov_factor * adv_base[lsb.bit_length() - 1]
                    ov_bits ^= lsb
            if best_loss is None or loss < best_loss or (loss == best_loss and rel_idx > best_idx):
                best_loss = loss
                best_idx = rel_idx
        target_cache[cache_key] = best_idx

    if best_idx < 0:
        return None
    best_mask = pkg_index.masks[best_idx]
    closed = [
        (adv, fb)
        for adv, fb in open_list
        if not (best_mask & (1 << pkg_index.bit_of[adv.advisory_id]))
    ]
    return releases[best_idx], closed


def _effective_rate(
    criticality: int, closed: list[tuple[Advisory, int]], day: int, gap: int
) -> float:
    h_max = gap if gap > _HORIZON else _HORIZON
    gap_sum = 0.0
    h_sum = 0.0
    for adv, fb in closed:
        base = criticality * adv.severity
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
    return (1.0 - _TAIL_WEIGHT) * (gap_sum / gap) + _TAIL_WEIGHT * (h_sum / _HORIZON)


def _next_window_gap(windows: frozenset[int], day: int) -> int:
    gap = 1
    while gap <= 7 and ((day + gap) % 7) not in windows:
        gap += 1
    return gap


def _select_upgrades(
    items: list[tuple[float, int, str, str, Version]], slots: int
) -> list[tuple[str, str, Version]]:
    if len(items) <= slots:
        items.sort(key=lambda item: (-item[0], item[2], item[3]))
        return [(item[2], item[3], item[4]) for item in items]

    by_rate = sorted(items, key=lambda item: (-item[0], item[2], item[3]))
    ref_rate = by_rate[slots - 1][0] * _REF_MULT

    # Score by forced-wait opportunity cost relative to ref_rate: a deployment whose
    # effective daily rate exceeds ref_rate loses `gap * (eff_rate - ref_rate)` if
    # deferred until its next window; items below ref_rate stay strictly ordered by rate.
    def score_key(item: tuple[float, int, str, str, Version]) -> tuple[float, str, str]:
        eff_rate, gap, dep_id, pkg, _ = item
        diff = eff_rate - ref_rate
        if diff > 0.0:
            return -(gap * diff), dep_id, pkg
        return -diff, dep_id, pkg

    items.sort(key=score_key)
    return [(item[2], item[3], item[4]) for item in items[:slots]]


def plan(snapshot: Snapshot, day: int, slots: int) -> list[tuple[str, str, Version]]:
    """Choose up to `slots` upgrades for `day` (pure, deterministic, never mutates snapshot)."""
    if slots <= 0:
        return []

    by_id: dict[str, Advisory] = {}
    for adv_list in snapshot.advisories.values():
        for adv in adv_list:
            by_id[adv.advisory_id] = adv

    pkg_indices: dict[str, _PackageIndex] = {}
    target_cache: dict[tuple[str, int, int, int], int] = {}
    weekday = day % 7
    items: list[tuple[float, int, str, str, Version]] = []

    for dep in snapshot.deployments:
        if weekday not in dep.windows or not dep.fix_by:
            continue

        gap = _next_window_gap(dep.windows, day)
        by_pkg: dict[str, list[tuple[Advisory, int]]] = {}
        for adv_id, fb in dep.fix_by.items():
            adv = by_id.get(adv_id)
            if adv is not None and adv.package in dep.packages:
                by_pkg.setdefault(adv.package, []).append((adv, fb))

        for pkg, open_list in by_pkg.items():
            pkg_index = pkg_indices.get(pkg)
            if pkg_index is None:
                pkg_index = _build_package_index(
                    snapshot.releases.get(pkg, ()), snapshot.advisories.get(pkg, ()), day
                )
                pkg_indices[pkg] = pkg_index

            chosen = _choose_target(pkg, dep.packages[pkg], open_list, pkg_index, day, target_cache)
            if chosen is None:
                continue
            target, closed = chosen
            eff_rate = _effective_rate(dep.criticality, closed, day, gap)
            items.append((eff_rate, gap, dep.deployment_id, pkg, target))

    return _select_upgrades(items, slots)
