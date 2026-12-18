"""Stage 3 dependency-aware patch planner (exposure/planner.py)."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
import math
from typing import Mapping, Sequence

from .depsolver import (
    DepEnv,
    PackageKey,
    PkgReqSummary,
    Requirement,
    SolveCache,
    Version,
    find_repair_bundle,
)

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

_PHASE1_MAX_BRANCHES = 64
_PHASE3_MAX_BRANCHES = 1000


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
    # advisory_id -> highest `until` of the acceptances covering the plan day
    accepted: Mapping[str, int] = field(default_factory=dict)
    # planned upgrades of the package here that were not carried out
    missed: Mapping[PackageKey, int] = field(default_factory=dict)


@dataclass(frozen=True)
class Snapshot:
    deployments: Sequence[Deployment]
    advisories: Mapping[PackageKey, Sequence[Advisory]]
    releases: Mapping[PackageKey, Sequence[Version]]
    # Every release with requirements, yanked ones included: a running version may be yanked.
    requires: Mapping[PackageKey, Mapping[Version, tuple[Requirement, ...]]] = field(
        default_factory=dict
    )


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


def _slot_key(dep_id: str, pkg: PackageKey, ver: Version):
    return (dep_id, pkg, ver) if pkg[0] == "plain" else (pkg, ver)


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


def _mask_loss(mask: int, overdue_mask: int, adv_base: list[int]) -> int:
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
    criticality: int,
    closed: list[tuple[Advisory, int]],
    day: int,
    gap: int,
    unit_cache: dict[tuple[str, int, int], float] | None = None,
) -> float:
    h_max = gap if gap > _HORIZON else _HORIZON
    inv_gap = (1.0 - _TAIL_WEIGHT) / gap
    inv_h = _TAIL_WEIGHT / _HORIZON
    total = 0.0
    for adv, fb in closed:
        ov_key = -1 if fb < day else (h_max if fb >= day + h_max - 1 else fb - day)
        ck = (adv.advisory_id, ov_key, gap)
        if unit_cache is not None:
            cached = unit_cache.get(ck)
            if cached is not None:
                total += criticality * cached
                continue

        gap_sum = 0.0
        h_sum = 0.0
        sev = adv.severity
        p = adv.likelihood / 1000.0
        if adv.exploited_day is not None and adv.exploited_day <= day:
            base = sev * _EXPLOITED_FACTOR
            for dt in range(h_max):
                wt = base * (_OVERDUE_FACTOR if dt > ov_key and ov_key != h_max else 1) if ov_key >= 0 else base * _OVERDUE_FACTOR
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
                ov = _OVERDUE_FACTOR if (ov_key < 0 or (ov_key != h_max and dt > ov_key)) else 1
                wt = sev * exp_f * ov
                if dt < gap:
                    gap_sum += wt
                if dt < _HORIZON:
                    h_sum += wt
                e_cur *= _DECAY_STEP
        else:
            for dt in range(h_max):
                ov = _OVERDUE_FACTOR if (ov_key < 0 or (ov_key != h_max and dt > ov_key)) else 1
                wt = sev * ov
                if dt < gap:
                    gap_sum += wt
                if dt < _HORIZON:
                    h_sum += wt
        unit_w = inv_gap * gap_sum + inv_h * h_sum
        if unit_cache is not None:
            unit_cache[ck] = unit_w
        total += criticality * unit_w
    return total


def _net_bundle_rate(
    criticality: int,
    bundle: dict[PackageKey, Version],
    by_pkg: dict[PackageKey, list[tuple[Advisory, int]]],
    pkg_indices: dict[PackageKey, _PackageIndex],
    snapshot: Snapshot,
    day: int,
    gap: int,
    unit_cache: dict[tuple[str, int, int], float] | None = None,
    accepted: Mapping[str, int] = {},
) -> float:
    """Net expected risk rate closed minus any newly opened advisories across `bundle`."""
    total_rate = 0.0
    for p, v in bundle.items():
        pkg_index = pkg_indices.get(p)
        if pkg_index is None:
            pkg_index = _build_package_index(
                snapshot.releases.get(p, ()), snapshot.advisories.get(p, ()), day
            )
            pkg_indices[p] = pkg_index

        rels = pkg_index.releases
        v_idx = bisect_left(rels, v)
        if v_idx >= len(rels) or rels[v_idx] != v:
            continue
        new_mask = pkg_index.masks[v_idx]

        open_list = by_pkg.get(p)
        open_mask = 0
        if open_list:
            closed: list[tuple[Advisory, int]] = []
            for adv, fb in open_list:
                b_idx = pkg_index.bit_of.get(adv.advisory_id)
                if b_idx is not None:
                    bit = 1 << b_idx
                    open_mask |= bit
                    if not (new_mask & bit):
                        closed.append((adv, fb))
            if closed:
                total_rate += _effective_rate(criticality, closed, day, gap, unit_cache)

        newly_opened_mask = new_mask & ~open_mask
        if newly_opened_mask:
            opened: list[tuple[Advisory, int]] = []
            for adv in snapshot.advisories.get(p, ()):
                b_idx = pkg_index.bit_of.get(adv.advisory_id)
                if (b_idx is not None and newly_opened_mask & (1 << b_idx)
                        and adv.advisory_id not in accepted):
                    sev = adv.severity
                    fb_days = 7 if sev >= 90 else (30 if sev >= 70 else (90 if sev >= 40 else 180))
                    opened.append((adv, day + fb_days))
            if opened:
                total_rate -= _effective_rate(criticality, opened, day, gap, unit_cache)

    return total_rate


def _next_window_gap(windows: frozenset[int], day: int) -> int:
    gap = 1
    while gap <= 7 and ((day + gap) % 7) not in windows:
        gap += 1
    return gap


def _best_closing_candidates(
    pkg_index: _PackageIndex,
    running: Version,
    open_list: list[tuple[Advisory, int]],
    day: int,
    valid_set: set[Version] | None,
) -> list[Version]:
    """Closing versions ordered from lowest residual loss (newest first on ties) to highest."""
    releases = pkg_index.releases
    start = bisect_right(releases, running)
    if start >= len(releases):
        return []

    open_mask = 0
    overdue_mask = 0
    for adv, fb in open_list:
        b_idx = pkg_index.bit_of.get(adv.advisory_id)
        if b_idx is not None:
            bit = 1 << b_idx
            open_mask |= bit
            if day > fb:
                overdue_mask |= bit

    if (pkg_index.suffix_and[start] & open_mask) == open_mask:
        return []

    scored: list[tuple[int, int, Version]] = []
    for base_loss, neg_idx, mask in pkg_index.by_loss:
        rel_idx = -neg_idx
        if rel_idx < start or (open_mask & ~mask) == 0:
            continue
        ver = releases[rel_idx]
        if valid_set is not None and ver not in valid_set:
            continue
        loss = base_loss
        if overdue_mask:
            ov_bits = overdue_mask & mask
            ov_factor = _OVERDUE_FACTOR - 1
            while ov_bits:
                lsb = ov_bits & -ov_bits
                loss += ov_factor * pkg_index.adv_base[lsb.bit_length() - 1]
                ov_bits ^= lsb
        scored.append((loss, neg_idx, ver))
    if not scored:
        return []
    scored.sort()
    return [ver for _, _, ver in scored]


def plan(snapshot: Snapshot, day: int, slots: int) -> list[tuple[str, PackageKey, Version]]:
    """Choose upgrades for `day` obeying Stage 3 rules (dependency-aware, shared slots)."""
    if slots <= 0:
        return []

    by_id: dict[str, Advisory] = {}
    for adv_list in snapshot.advisories.values():
        for adv in adv_list:
            by_id[adv.advisory_id] = adv

    pkg_indices: dict[PackageKey, _PackageIndex] = {}
    pkg_summaries: dict[PackageKey, PkgReqSummary] = {}
    target_cache: dict[tuple[PackageKey, int, int, int], int] = {}
    rate_cache: dict[tuple[str, int, int], float] = {}
    solve_cache = SolveCache()
    empty_paid: dict[PackageKey, set[Version]] = {}
    weekday = day % 7

    dep_relevant_pkgs: set[PackageKey] = set()
    if snapshot.requires:
        for p, rel_map in snapshot.requires.items():
            if rel_map:
                dep_relevant_pkgs.add(p)
                for reqs in rel_map.values():
                    for req in reqs:
                        dep_relevant_pkgs.add(req.package)

    env_by_running: dict[tuple[tuple[PackageKey, Version], ...], DepEnv] = {}
    dep_envs: dict[str, DepEnv | None] = {}
    dep_packages: dict[str, Mapping[PackageKey, Version]] = {}
    dep_accepted: dict[str, Mapping[str, int]] = {}
    dep_by_pkg: dict[str, dict[PackageKey, list[tuple[Advisory, int]]]] = {}
    no_closer: set[tuple[str, PackageKey]] = set()

    _UnitMember = tuple[str, tuple[tuple[PackageKey, Version], ...], float, int]
    plain_units: list[tuple[frozenset, list[_UnitMember]]] = []
    shared_groups: dict[frozenset, list[_UnitMember]] = {}

    by_id_get = by_id.get
    for dep in snapshot.deployments:
        if weekday not in dep.windows or not dep.fix_by or _is_frozen(dep, day):
            continue

        dep_id = dep.deployment_id
        dep_pkgs = dep.packages
        dep_packages[dep_id] = dep_pkgs
        dep_accepted[dep_id] = dep.accepted
        env: DepEnv | None = None
        if dep_relevant_pkgs:
            rel_keys = dep_relevant_pkgs & dep_pkgs.keys()
            if rel_keys:
                rel_running = {p: dep_pkgs[p] for p in rel_keys}
                r_key = tuple(sorted(rel_running.items()))
                env = env_by_running.get(r_key)
                if env is None:
                    env = DepEnv(
                        rel_running,
                        snapshot.releases,
                        snapshot.requires,
                        pkg_summaries,
                        running_key=r_key,
                    )
                    env_by_running[r_key] = env
        dep_envs[dep_id] = env
        gap = _next_window_gap(dep.windows, day)

        by_pkg: dict[PackageKey, list[tuple[Advisory, int]]] = {}
        for adv_id, fb in dep.fix_by.items():
            adv = by_id_get(adv_id)
            # An exposure accepted today weighs nothing and rule 4 ignores it.
            if adv is not None and adv.package in dep_pkgs and adv_id not in dep.accepted:
                by_pkg.setdefault(adv.package, []).append((adv, fb))
        dep_by_pkg[dep_id] = by_pkg
        seen_dep_bundles: set[tuple] = set()
        env_has_deps = env is not None and env.has_deps

        for pkg, open_list in by_pkg.items():
            pkg_index = pkg_indices.get(pkg)
            if pkg_index is None:
                pkg_index = _build_package_index(
                    snapshot.releases.get(pkg, ()), snapshot.advisories.get(pkg, ()), day
                )
                pkg_indices[pkg] = pkg_index

            bundle: dict[PackageKey, Version] | None = None
            net_rate = 0.0
            cur_ver = dep_pkgs[pkg]

            chosen = _choose_target(
                pkg, cur_ver, open_list, pkg_index, day, target_cache
            )
            if chosen is None:
                no_closer.add((dep_id, pkg))
                continue

            if not env_has_deps or pkg not in dep_relevant_pkgs:
                _, target, closed, _, _ = chosen
                bundle = {pkg: target}
                net_rate = _effective_rate(dep.criticality, closed, day, gap, rate_cache)
            else:
                assert env is not None
                if env.single_valid(pkg, chosen[1]):
                    bundle = {pkg: chosen[1]}
                    net_rate = _effective_rate(dep.criticality, chosen[2], day, gap, rate_cache)

                if bundle is None:
                    valid_seq = env.valid_newer(pkg)
                    if not valid_seq:
                        no_closer.add((dep_id, pkg))
                        continue
                    valid_set = set(valid_seq)

                    cands = _best_closing_candidates(
                        pkg_index, cur_ver, open_list, day, valid_set
                    )
                    if not cands:
                        open_mask = 0
                        for adv, _ in open_list:
                            b_idx = pkg_index.bit_of.get(adv.advisory_id)
                            if b_idx is not None:
                                open_mask |= 1 << b_idx
                        rels = pkg_index.releases
                        start = bisect_right(rels, cur_ver)
                        cands = [
                            rels[i]
                            for i in range(len(rels) - 1, start - 1, -1)
                            if rels[i] in valid_set and (open_mask & ~pkg_index.masks[i]) != 0
                        ]
                    if not cands:
                        no_closer.add((dep_id, pkg))
                        continue

                    single_bundle: dict[PackageKey, Version] | None = None
                    for v in cands:
                        if env.single_valid(pkg, v):
                            single_bundle = {pkg: v}
                            break

                    repair_bundle: dict[PackageKey, Version] | None = None
                    if single_bundle is None or cands[0] != single_bundle[pkg]:
                        repair_bundle = find_repair_bundle(
                            env,
                            {},
                            empty_paid,
                            slots,
                            pkg,
                            cands[:6],
                            max_branches=_PHASE1_MAX_BRANCHES,
                            cache=solve_cache,
                        )

                    if repair_bundle is not None and single_bundle is not None:
                        s_rate = _net_bundle_rate(
                            dep.criticality, single_bundle, by_pkg, pkg_indices, snapshot, day, gap,
                            rate_cache, dep.accepted
                        )
                        r_rate = _net_bundle_rate(
                            dep.criticality, repair_bundle, by_pkg, pkg_indices, snapshot, day, gap,
                            rate_cache, dep.accepted
                        )
                        if (r_rate / len(repair_bundle)) > s_rate:
                            bundle = repair_bundle
                            net_rate = r_rate
                        else:
                            bundle = single_bundle
                            net_rate = s_rate
                    elif repair_bundle is not None:
                        bundle = repair_bundle
                        net_rate = _net_bundle_rate(
                            dep.criticality, bundle, by_pkg, pkg_indices, snapshot, day, gap,
                            rate_cache, dep.accepted
                        )
                    elif single_bundle is not None:
                        bundle = single_bundle
                        net_rate = _net_bundle_rate(
                            dep.criticality, bundle, by_pkg, pkg_indices, snapshot, day, gap,
                            rate_cache, dep.accepted
                        )

            if bundle is None or net_rate <= 0.0:
                continue

            items = tuple(sorted(bundle.items()))
            if items in seen_dep_bundles:
                continue
            seen_dep_bundles.add(items)
            member: _UnitMember = (dep_id, items, net_rate, gap)
            if pkg[0] == "plain":
                s_keys = frozenset((dep_id, p, v) for p, v in items)
                plain_units.append((s_keys, [member]))
            else:
                s_keys = frozenset(items)
                shared_groups.setdefault(s_keys, []).append(member)

    all_units: list[tuple[frozenset, list[_UnitMember]]] = plain_units + list(shared_groups.items())

    upgrades: list[tuple[str, PackageKey, Version]] = []
    dep_upgrades: dict[str, dict[PackageKey, Version]] = {}
    du_rel: set[str] = set()
    paid_slots: set = set()
    paid_by_pkg: dict[PackageKey, set[Version]] = {}

    if all_units:
        total_possible_slots = sum(len(s_keys) for s_keys, _ in all_units)
        unit_records: list[tuple[float, float, frozenset, list[_UnitMember]]] = []
        for s_keys, members in all_units:
            tot_rate = sum(m[2] for m in members)
            eff_gap = sum(m[2] * m[3] for m in members) / tot_rate if tot_rate > 0.0 else 1.0
            unit_rate = tot_rate / len(s_keys)
            unit_records.append((unit_rate, eff_gap, s_keys, members))

        unit_records.sort(key=lambda r: (-r[0], -len(r[3]), r[3][0][0]))

        if total_possible_slots > slots:
            cum = 0
            ref_rate = unit_records[-1][0] * _REF_MULT
            for u_rate, _, s_keys, _ in unit_records:
                cum += len(s_keys)
                if cum >= slots:
                    ref_rate = u_rate * _REF_MULT
                    break

            def unit_score(rec: tuple[float, float, frozenset, list[_UnitMember]]):
                u_rate, eg, _, members = rec
                diff = u_rate - ref_rate
                if diff > 0.0:
                    return -(eg * diff), members[0][0], members[0][1]
                return -diff, members[0][0], members[0][1]

            unit_records.sort(key=unit_score)

        for _, _, s_keys, members in unit_records:
            rem_slots = slots - len(paid_slots)
            need_keys = s_keys - paid_slots
            if len(need_keys) > rem_slots:
                continue

            valid_members: list[tuple[str, list[tuple[PackageKey, Version]]]] = []
            needed_for_valid: set = set()
            for dep_id, items, _, _ in members:
                du = dep_upgrades.setdefault(dep_id, {})
                conflict = False
                new_items: list[tuple[PackageKey, Version]] = []
                for p, v in items:
                    if p in du:
                        if du[p] != v:
                            conflict = True
                            break
                    else:
                        new_items.append((p, v))
                if conflict or not new_items:
                    continue
                env = dep_envs[dep_id]
                if env is not None and env.has_deps and dep_id in du_rel:
                    has_rel_new = False
                    for p, _ in new_items:
                        if p in dep_relevant_pkgs:
                            has_rel_new = True
                            break
                    if has_rel_new:
                        eff = dict(env.running)
                        moved: set[PackageKey] = set()
                        for p, v in du.items():
                            if p in eff:
                                eff[p] = v
                                moved.add(p)
                        for p, v in new_items:
                            if p in eff:
                                eff[p] = v
                                moved.add(p)
                        if moved and env.broken(eff, moved) is not None:
                            continue
                valid_members.append((dep_id, new_items))
                for p, v in new_items:
                    sk = _slot_key(dep_id, p, v)
                    if sk not in paid_slots:
                        needed_for_valid.add(sk)

            if valid_members and len(needed_for_valid) <= rem_slots:
                for dep_id, new_items in valid_members:
                    du = dep_upgrades[dep_id]
                    for p, v in new_items:
                        du[p] = v
                        if p in dep_relevant_pkgs:
                            du_rel.add(dep_id)
                        sk = _slot_key(dep_id, p, v)
                        paid_slots.add(sk)
                        if p[0] != "plain":
                            paid_by_pkg.setdefault(p, set()).add(v)
                        upgrades.append((dep_id, p, v))

    # Free shared-slot pass: add zero-slot shared upgrades with strict net risk reduction.
    if paid_by_pkg:
        paid_sorted = {p: sorted(vs, reverse=True) for p, vs in paid_by_pkg.items()}
        for dep_id, by_pkg in dep_by_pkg.items():
            env = dep_envs[dep_id]
            dep_pkgs = dep_packages[dep_id]
            du = dep_upgrades.setdefault(dep_id, {})
            env_has_deps = env is not None and env.has_deps
            for pkg, open_list in by_pkg.items():
                if pkg[0] == "plain" or pkg in du:
                    continue
                opts = paid_sorted.get(pkg)
                if not opts:
                    continue
                pkg_index = pkg_indices[pkg]
                running = dep_pkgs[pkg]
                open_mask = 0
                overdue_mask = 0
                for adv, fb in open_list:
                    b_idx = pkg_index.bit_of.get(adv.advisory_id)
                    if b_idx is not None:
                        bit = 1 << b_idx
                        open_mask |= bit
                        if day > fb:
                            overdue_mask |= bit
                accepted_mask = 0
                for adv_id in dep_accepted[dep_id]:
                    b_idx = pkg_index.bit_of.get(adv_id)
                    if b_idx is not None:
                        accepted_mask |= 1 << b_idx
                cur_loss = _mask_loss(open_mask, overdue_mask, pkg_index.adv_base)
                best_v = None
                best_loss = cur_loss
                pkg_has_deps = env_has_deps and pkg in dep_relevant_pkgs
                for v in opts:
                    if v <= running:
                        break
                    v_idx = bisect_left(pkg_index.releases, v)
                    if v_idx >= len(pkg_index.releases) or pkg_index.releases[v_idx] != v:
                        continue
                    mask = pkg_index.masks[v_idx]
                    if (open_mask & ~mask) == 0:
                        continue
                    res_loss = _mask_loss(mask & ~accepted_mask, overdue_mask, pkg_index.adv_base)
                    if res_loss >= best_loss:
                        continue
                    if pkg_has_deps:
                        assert env is not None
                        eff = dict(env.running)
                        moved_free: set[PackageKey] = {pkg}
                        for dp, dv in du.items():
                            if dp in eff:
                                eff[dp] = dv
                                moved_free.add(dp)
                        eff[pkg] = v
                        if env.broken(eff, moved_free) is not None:
                            continue
                    best_loss = res_loss
                    best_v = v
                if best_v is not None:
                    du[pkg] = best_v
                    upgrades.append((dep_id, pkg, best_v))

    # Rule 4 completion pass: if fewer than `slots` slots are used, ensure no open exposure
    # on any eligible deployment can be closed by a Rule-3-valid upgrade set in remaining slots.
    if len(paid_slots) < slots and dep_by_pkg:
        dep_epoch: dict[str, int] = {d_id: 0 for d_id in dep_by_pkg}
        shared_epoch = 0
        failed_pair: dict[tuple[str, PackageKey], tuple[int, int, int]] = {}

        while len(paid_slots) < slots:
            added_any = False

            for dep_id, by_pkg in dep_by_pkg.items():
                if len(paid_slots) >= slots:
                    break
                env = dep_envs[dep_id]
                dep_pkgs = dep_packages[dep_id]
                du = dep_upgrades.setdefault(dep_id, {})
                env_has_deps = env is not None and env.has_deps

                for pkg, open_list in by_pkg.items():
                    if pkg in du or (dep_id, pkg) in no_closer:
                        continue
                    rem_slots = slots - len(paid_slots)
                    if rem_slots == 0:
                        break
                    state_sig = (dep_epoch[dep_id], shared_epoch, rem_slots)
                    if failed_pair.get((dep_id, pkg)) == state_sig:
                        continue

                    pkg_index = pkg_indices[pkg]
                    running = dep_pkgs[pkg]
                    open_mask = 0
                    for adv, _ in open_list:
                        b_idx = pkg_index.bit_of.get(adv.advisory_id)
                        if b_idx is not None:
                            open_mask |= 1 << b_idx

                    rels = pkg_index.releases
                    start = bisect_right(rels, running)
                    bundle: dict[PackageKey, Version] | None = None

                    if not env_has_deps or pkg not in dep_relevant_pkgs:
                        best_key: tuple[int, int] | None = None
                        best_v = None
                        for i in range(start, len(rels)):
                            if (open_mask & ~pkg_index.masks[i]) != 0:
                                loss = _mask_loss(pkg_index.masks[i], 0, pkg_index.adv_base)
                                k = (loss, -i)
                                if best_key is None or k < best_key:
                                    best_key = k
                                    best_v = rels[i]
                        if best_v is None:
                            failed_pair[(dep_id, pkg)] = state_sig
                            continue
                        bundle = {pkg: best_v}
                    else:
                        assert env is not None
                        valid_seq = env.valid_newer(pkg)
                        if not valid_seq:
                            failed_pair[(dep_id, pkg)] = state_sig
                            continue
                        valid_set = set(valid_seq)
                        closers_scored: list[tuple[int, int, Version]] = []
                        for i in range(start, len(rels)):
                            v = rels[i]
                            if v not in valid_set:
                                continue
                            if (open_mask & ~pkg_index.masks[i]) != 0:
                                loss = _mask_loss(pkg_index.masks[i], 0, pkg_index.adv_base)
                                closers_scored.append((loss, -i, v))
                        if not closers_scored:
                            failed_pair[(dep_id, pkg)] = state_sig
                            continue
                        closers_scored.sort()
                        closers = [v for _, _, v in closers_scored]
                        base_rel = {p: v for p, v in du.items() if p in dep_relevant_pkgs}
                        bundle = find_repair_bundle(
                            env,
                            base_rel,
                            paid_by_pkg,
                            rem_slots,
                            pkg,
                            closers,
                            max_branches=_PHASE3_MAX_BRANCHES,
                            cache=solve_cache,
                        )

                    if bundle is not None:
                        new_shared = False
                        rel_changed = False
                        for p, v in bundle.items():
                            du[p] = v
                            if p in dep_relevant_pkgs:
                                rel_changed = True
                            sk = _slot_key(dep_id, p, v)
                            if sk not in paid_slots and p[0] != "plain":
                                new_shared = True
                                paid_by_pkg.setdefault(p, set()).add(v)
                            paid_slots.add(sk)
                            upgrades.append((dep_id, p, v))
                        if rel_changed:
                            dep_epoch[dep_id] += 1
                        if new_shared:
                            shared_epoch += 1
                        added_any = True
                        break
                    failed_pair[(dep_id, pkg)] = state_sig

                if added_any and len(paid_slots) >= slots:
                    break

            if not added_any:
                break

    return upgrades
