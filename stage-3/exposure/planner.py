"""Stage 2 patch planner (exposure/planner.py)."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
import math
from typing import Any, Mapping, Sequence

PackageKey = tuple[str, str]
Version = Any

_EXPLOITED_FACTOR = 10
_OVERDUE_FACTOR = 5

# Lookahead horizon (days) used to smooth urgency across near-term fix_by deadlines
# and exploitation likelihood when comparing upgrades with different maintenance gaps.
_HORIZON = 7
# Fraction of the marginal slot's rate used as the opportunity-cost baseline (ref_rate)
# when prioritizing rare-window deployments whose rate exceeds the slot cutoff.
_REF_MULT = 0.85
# Blend weight between the steady-state _HORIZON average rate and the forced-wait avg_gap
# rate: eff_rate = (1 - _TAIL_WEIGHT) * avg_gap + _TAIL_WEIGHT * avg_horizon.
_TAIL_WEIGHT = 0.5
_DECAY_STEP = math.exp(-0.1)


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
class Requirement:
    """A release works only with `package` at introduced <= version < fixed."""
    package: PackageKey
    introduced: Version | None
    fixed: Version | None


@dataclass(frozen=True)
class Snapshot:
    deployments: Sequence[Deployment]
    advisories: Mapping[PackageKey, Sequence[Advisory]]
    releases: Mapping[PackageKey, Sequence[Version]]
    # Every release with requirements, yanked ones included: a running version may be yanked.
    requires: Mapping[PackageKey, Mapping[Version, tuple[Requirement, ...]]] = field(
        default_factory=dict)


@dataclass(frozen=True)
class _PackageIndex:
    releases: Sequence[Version]
    bit_of: Mapping[str, int]
    adv_base: list[int]                    # severity * (10 if exploited <= day else 1)
    masks: list[int]                       # masks[i]: bitmask of advisories covering releases[i]
    suffix_and: list[int]                  # suffix_and[i]: advisories covering ALL releases[i:]
    by_loss: list[tuple[int, int, int]]    # (base_loss, -rel_idx, mask), sorted ascending


def _is_frozen(deployment: Deployment, day: int) -> bool:
    return any(start <= day <= end for start, end in deployment.frozen)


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


def _mask_loss(
    mask: int, overdue_mask: int, adv_base: list[int]
) -> int:
    loss = 0
    rem = mask
    while rem:
        lsb = rem & -rem
        loss += adv_base[lsb.bit_length() - 1]
        rem ^= lsb
    if overdue_mask:
        ov_bits = overdue_mask & mask
        ov_factor = _OVERDUE_FACTOR - 1
        while ov_bits:
            lsb = ov_bits & -ov_bits
            loss += ov_factor * adv_base[lsb.bit_length() - 1]
            ov_bits ^= lsb
    return loss


def _choose_target(
    pkg: PackageKey,
    running: Version,
    open_list: list[tuple[Advisory, int]],
    pkg_index: _PackageIndex,
    day: int,
    target_cache: dict[tuple[PackageKey, int, int, int], int],
) -> tuple[int, Version, list[tuple[Advisory, int]], int, int] | None:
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

    newest_idx = len(releases) - 1
    newest_mask = pkg_index.masks[newest_idx]
    if (newest_mask & open_mask) == unclosable and (newest_mask & ~open_mask) == 0:
        closed = [
            (adv, fb)
            for adv, fb in open_list
            if not (newest_mask & (1 << pkg_index.bit_of[adv.advisory_id]))
        ]
        return newest_idx, releases[newest_idx], closed, open_mask, overdue_mask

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
    return best_idx, releases[best_idx], closed, open_mask, overdue_mask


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


# (eff_rate, gap, dep_id, pkg, target_idx, target, running, open_mask, overdue_mask)
_Member = tuple[float, int, str, PackageKey, int, Version, Version, int, int]


def _select_slot_groups(
    all_groups: list[list[_Member]], slots: int
) -> tuple[list[list[_Member]], list[_Member]]:
    if len(all_groups) <= slots:
        all_groups.sort(key=lambda g: (-sum(m[0] for m in g), g[0][2], g[0][3]))
        return all_groups, []

    group_rates: list[tuple[float, float, str, PackageKey, list[_Member]]] = []
    for g in all_groups:
        total_rate = sum(m[0] for m in g)
        eff_gap = sum(m[0] * m[1] for m in g) / total_rate if total_rate > 0.0 else 1.0
        group_rates.append((total_rate, eff_gap, g[0][2], g[0][3], g))

    group_rates.sort(key=lambda item: (-item[0], item[2], item[3]))
    ref_rate = group_rates[slots - 1][0] * _REF_MULT

    # Score each slot unit by forced-wait opportunity cost relative to ref_rate:
    # deferring a slot unit whose rate exceeds ref_rate costs `eff_gap * (rate - ref_rate)`.
    def score_key(item: tuple[float, float, str, PackageKey, list[_Member]]):
        tot, eg, dep_id, pkg, _ = item
        diff = tot - ref_rate
        if diff > 0.0:
            return -(eg * diff), dep_id, pkg
        return -diff, dep_id, pkg

    group_rates.sort(key=score_key)
    selected = [item[4] for item in group_rates[:slots]]
    leftover = [m for item in group_rates[slots:] for m in item[4]]
    return selected, leftover


def _add_free_shared_upgrades(
    upgrades: list[tuple[str, PackageKey, Version]],
    upgraded: set[tuple[str, PackageKey]],
    selected_shared: dict[PackageKey, list[tuple[int, Version]]],
    leftover: list[_Member],
    pkg_indices: dict[PackageKey, _PackageIndex],
) -> None:
    if not selected_shared or not leftover:
        return
    for _, _, dep_id, pkg, _, _, running, open_mask, overdue_mask in leftover:
        if pkg[0] == "plain" or (dep_id, pkg) in upgraded:
            continue
        opts = selected_shared.get(pkg)
        if not opts:
            continue
        pkg_index = pkg_indices[pkg]
        cur_loss = _mask_loss(open_mask, overdue_mask, pkg_index.adv_base)
        best_ver = None
        best_loss = cur_loss
        best_idx = -1
        for t_idx, t_ver in opts:
            if t_ver <= running:
                continue
            mask = pkg_index.masks[t_idx]
            if (open_mask & ~mask) == 0:
                continue
            res_loss = _mask_loss(mask, overdue_mask, pkg_index.adv_base)
            if res_loss < best_loss or (res_loss == best_loss and t_idx > best_idx and res_loss < cur_loss):
                best_loss = res_loss
                best_idx = t_idx
                best_ver = t_ver
        if best_ver is not None:
            upgrades.append((dep_id, pkg, best_ver))
            upgraded.add((dep_id, pkg))


def plan(snapshot: Snapshot, day: int, slots: int) -> list[tuple[str, PackageKey, Version]]:
    """Choose upgrades for `day` obeying Stage 2 rules (shared slots, frozen/yanked excluded)."""
    if slots <= 0:
        return []

    by_id: dict[str, Advisory] = {}
    for adv_list in snapshot.advisories.values():
        for adv in adv_list:
            by_id[adv.advisory_id] = adv

    pkg_indices: dict[PackageKey, _PackageIndex] = {}
    target_cache: dict[tuple[PackageKey, int, int, int], int] = {}
    weekday = day % 7

    plain_groups: list[list[_Member]] = []
    shared_groups: dict[tuple[PackageKey, Version], list[_Member]] = {}

    for dep in snapshot.deployments:
        if weekday not in dep.windows or not dep.fix_by or _is_frozen(dep, day):
            continue

        gap = _next_window_gap(dep.windows, day)
        by_pkg: dict[PackageKey, list[tuple[Advisory, int]]] = {}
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

            chosen = _choose_target(
                pkg, dep.packages[pkg], open_list, pkg_index, day, target_cache
            )
            if chosen is None:
                continue
            target_idx, target, closed, open_mask, overdue_mask = chosen
            eff_rate = _effective_rate(dep.criticality, closed, day, gap)
            member: _Member = (
                eff_rate, gap, dep.deployment_id, pkg,
                target_idx, target, dep.packages[pkg], open_mask, overdue_mask,
            )
            if pkg[0] == "plain":
                plain_groups.append([member])
            else:
                shared_groups.setdefault((pkg, target), []).append(member)

    all_groups = plain_groups + list(shared_groups.values())
    if not all_groups:
        return []

    selected_groups, leftover = _select_slot_groups(all_groups, slots)
    upgrades: list[tuple[str, PackageKey, Version]] = []
    upgraded: set[tuple[str, PackageKey]] = set()
    selected_shared: dict[PackageKey, list[tuple[int, Version]]] = {}
    seen_shared: set[tuple[PackageKey, Version]] = set()

    for g in selected_groups:
        for m in g:
            dep_id, pkg, target_idx, target = m[2], m[3], m[4], m[5]
            upgrades.append((dep_id, pkg, target))
            upgraded.add((dep_id, pkg))
            if pkg[0] != "plain" and (pkg, target) not in seen_shared:
                seen_shared.add((pkg, target))
                selected_shared.setdefault(pkg, []).append((target_idx, target))

    _add_free_shared_upgrades(upgrades, upgraded, selected_shared, leftover, pkg_indices)
    return upgrades
