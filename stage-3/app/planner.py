from __future__ import annotations

import heapq
from bisect import bisect_left, bisect_right
from typing import Any, Optional

from .versions import in_ranges

PkgKey = tuple[str, str]
Key = Any
Range = tuple[Optional[Key], Optional[Key]]


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if len(intervals) <= 1:
        return intervals
    intervals.sort()
    merged: list[tuple[int, int]] = [intervals[0]]
    for start, end in intervals[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return merged


def _build_pkg_mask_table(
    day: int,
    pkg_rels: list[Key],
    pkg_advs: list[tuple[str, dict]],
) -> tuple[
    dict[str, tuple[int, int]],
    list[tuple[int, list[Key], int]],
    dict[Key, tuple[int, int]],
]:
    """Sweep advisory ranges over `pkg_rels` once in O(advs * ranges + rels).

    Returns:
      adv_index: {adv_id: (bit_idx, unit_w)}
      masks_sorted: [(T_val, vers_asc, mask)] sorted by (T_val, vers_asc[0])
      rel_info: {key: (mask, t_val)}
    """
    num_rels = len(pkg_rels)
    diff = [0] * (num_rels + 1)
    adv_index: dict[str, tuple[int, int]] = {}
    adv_unit_w: list[int] = [0] * len(pkg_advs)

    for i, (adv_id, adv) in enumerate(pkg_advs):
        exploited_day = adv["exploited_day"]
        exp_mult = 10 if (exploited_day is not None and exploited_day <= day) else 1
        unit_w = adv["severity"] * exp_mult
        adv_unit_w[i] = unit_w
        adv_index[adv_id] = (i, unit_w)

        intervals: list[tuple[int, int]] = []
        for intro, fixed in adv["ranges"]:
            left = 0 if intro is None else bisect_left(pkg_rels, intro)
            right = num_rels if fixed is None else bisect_left(pkg_rels, fixed)
            if left < right:
                intervals.append((left, right))
        if not intervals:
            continue
        bit = 1 << i
        for left, right in _merge_intervals(intervals):
            diff[left] ^= bit
            diff[right] ^= bit

    cur_mask = 0
    cur_t = 0
    vers_by_mask: dict[int, list[Key]] = {}
    t_by_mask: dict[int, int] = {}
    rel_info: dict[Key, tuple[int, int]] = {}

    for idx in range(num_rels):
        delta = diff[idx]
        if delta:
            tmp = delta
            while tmp:
                lsb = tmp & -tmp
                bit_i = lsb.bit_length() - 1
                if cur_mask & lsb:
                    cur_t -= adv_unit_w[bit_i]
                else:
                    cur_t += adv_unit_w[bit_i]
                tmp ^= lsb
            cur_mask ^= delta
        key = pkg_rels[idx]
        rel_info[key] = (cur_mask, cur_t)
        bucket = vers_by_mask.get(cur_mask)
        if bucket is None:
            vers_by_mask[cur_mask] = [key]
            t_by_mask[cur_mask] = cur_t
        else:
            bucket.append(key)

    masks_sorted = [(t_by_mask[m], vers, m) for m, vers in vers_by_mask.items()]
    masks_sorted.sort(key=lambda item: (item[0], item[1][0]))
    return adv_index, masks_sorted, rel_info


def _eval_dep_for_pkg(
    day: int,
    crit: int,
    current_ver: Key,
    open_exps: list[tuple[str, int]],
    adv_index: dict[str, tuple[int, int]],
    masks_sorted: list[tuple[int, list[Key], int]],
) -> Optional[tuple[int, Key, int, int, int, list[tuple[int, int]], list[tuple[int, int]]]]:
    """Compute per-(dep, pkg) best upgrade and reusable exposure stats.

    Returns None if no release > current_ver closes any open exposure.
    Otherwise returns:
      (best_net_gain, best_ver, best_min_fix_by,
       open_mask, open_total_cur_w, overdue_open, open_items)
    """
    open_mask = 0
    open_total_cur_w = 0
    overdue_open: list[tuple[int, int]] = []
    open_items: list[tuple[int, int]] = []

    for adv_id, fix_by in open_exps:
        adv_i, unit_w = adv_index[adv_id]
        open_mask |= 1 << adv_i
        new_w = crit * unit_w
        if day > fix_by:
            cur_w = new_w * 5
            if new_w:
                overdue_open.append((adv_i, cur_w - new_w))
        else:
            cur_w = new_w
        open_total_cur_w += cur_w
        open_items.append((adv_i, fix_by))

    best_penalty: Optional[int] = None
    best_ver: Optional[Key] = None
    best_mask = 0

    for t_val, vers, mask in masks_sorted:
        base_penalty = crit * t_val
        if best_penalty is not None and base_penalty > best_penalty:
            break
        if vers[-1] <= current_ver:
            continue
        if (open_mask & ~mask) == 0:
            continue

        ov_stay = 0
        if overdue_open:
            for adv_i, diff_w in overdue_open:
                if (mask >> adv_i) & 1:
                    ov_stay += diff_w

        penalty = base_penalty + ov_stay
        if best_penalty is None or penalty <= best_penalty:
            cand_ver = vers[bisect_right(vers, current_ver)]
            if (
                best_penalty is None
                or penalty < best_penalty
                or cand_ver < best_ver
            ):
                best_penalty = penalty
                best_ver = cand_ver
                best_mask = mask

    if best_ver is None or best_penalty is None:
        return None

    net_gain = open_total_cur_w - best_penalty
    min_closed_fix_by: Optional[int] = None
    for adv_i, fix_by in open_items:
        if not ((best_mask >> adv_i) & 1):
            if min_closed_fix_by is None or fix_by < min_closed_fix_by:
                min_closed_fix_by = fix_by

    return (
        net_gain,
        best_ver,
        min_closed_fix_by if min_closed_fix_by is not None else 0,
        open_mask,
        open_total_cur_w,
        overdue_open,
        open_items,
    )


def choose_upgrades(
    day: int,
    slots: int,
    deployments: list[dict],
    releases: dict[PkgKey, list[Key]],
    advisories: dict[str, dict],
) -> list[tuple[str, PkgKey, Key]]:
    """Select upgrades on `day` within `slots` (shared across non-plain
    (package, target_key) pairs; 1 slot per plain upgrade) to minimize
    quarter loss while strictly preserving Rules 3 and 4 (rows 114-116).
    """
    if slots <= 0 or not deployments:
        return []

    active_pkgs: set[PkgKey] = set()
    # per-package list of (dep_id, crit, current_ver, open_exps)
    deps_by_pkg: dict[PkgKey, list[tuple[str, int, Key, list[tuple[str, int]]]]] = {}

    for dep in deployments:
        open_list = dep["open"]
        if not open_list:
            continue
        packages: dict[PkgKey, Key] = dep["packages"]
        open_by_pkg: dict[PkgKey, list[tuple[str, int]]] = {}
        for exp in open_list:
            pkg = exp["package"]
            if pkg not in packages:
                continue
            active_pkgs.add(pkg)
            bucket = open_by_pkg.get(pkg)
            if bucket is None:
                open_by_pkg[pkg] = [(exp["advisory_id"], exp["fix_by"])]
            else:
                bucket.append((exp["advisory_id"], exp["fix_by"]))
        dep_id = dep["deployment_id"]
        crit = dep["criticality"]
        for pkg, open_exps in open_by_pkg.items():
            deps_by_pkg.setdefault(pkg, []).append(
                (dep_id, crit, packages[pkg], open_exps)
            )

    if not active_pkgs:
        return []

    advs_by_pkg: dict[PkgKey, list[tuple[str, dict]]] = {pkg: [] for pkg in active_pkgs}
    for adv_id, adv in advisories.items():
        pkg = adv["package"]
        if pkg in advs_by_pkg:
            advs_by_pkg[pkg].append((adv_id, adv))

    chosen: dict[tuple[str, PkgKey], Key] = {}
    chosen_shared: dict[PkgKey, list[tuple[Key, int, int]]] = {}  # pkg -> [(ver, mask, t_val)]
    # Max-heap entries:
    # (-gain, min_fix_by, is_nonplain, dep_id, pkg[0], pkg[1], target_ver, gen)
    # where is_nonplain is 0 for plain, 1 for non-plain (or doesn't matter; dep_id/pkg unique)
    heap: list[tuple[int, int, int, str, str, str, Key, int]] = []

    # State per non-plain package for incremental updates on slot selection
    # pkg -> dict with keys:
    #   "deps": list of dep records
    #   "cand_vs": sorted list of candidate Keys
    #   "cand_data": dict[Key, [total_gain, pos_count, any_count, min_fix, eligible_list]]
    #   "dep_links": list of list[(Key, gain_for_dep, closed_min_fix)]
    #   "dep_assigned": list[bool]
    #   "rel_info": {Key: (mask, t_val)}
    #   "gen": int
    nonplain_state: dict[PkgKey, dict[str, Any]] = {}

    def _compute_best_nonplain_entry(pkg: PkgKey) -> Optional[tuple[int, int, int, str, str, str, Key, int]]:
        st = nonplain_state[pkg]
        cand_data = st["cand_data"]
        best_tuple: Optional[tuple[int, int, Key]] = None
        for v in st["cand_vs"]:
            total_pos_gain, total_all_gain, pos_cnt, any_cnt, _min_fix, _elig = cand_data[v]
            if any_cnt == 0:
                continue
            # Prefer slots with positive-gain deployments; only use negative-only slots for Rule 4 tail
            score = total_pos_gain if pos_cnt > 0 else total_all_gain
            # Recompute min_fix across active eligible deployments only on top contenders
            # Use quick tuple (-score, v) first? No, tie-break on min_fix then v:
            cand_key = (-score, v)
            if best_tuple is None:
                best_tuple = cand_key
            elif cand_key[0] < best_tuple[0]:
                best_tuple = cand_key
            elif cand_key[0] == best_tuple[0]:
                # Exact tie on score: compute min_fix for both to break ties by urgency
                pass
        if best_tuple is None:
            return None

        best_neg_score = best_tuple[0]
        # Gather all candidates tying on best_neg_score to break ties accurately by min_fix_by, then v
        best_v: Optional[Key] = None
        best_min_fix = 0
        dep_assigned = st["dep_assigned"]
        for v in st["cand_vs"]:
            total_pos_gain, total_all_gain, pos_cnt, any_cnt, _mf, elig = cand_data[v]
            if any_cnt == 0:
                continue
            score = total_pos_gain if pos_cnt > 0 else total_all_gain
            if -score != best_neg_score:
                continue
            mf: Optional[int] = None
            for dep_idx, d_gain, d_mf in elig:
                if dep_assigned[dep_idx]:
                    continue
                if pos_cnt > 0 and d_gain < 0:
                    continue
                if mf is None or d_mf < mf:
                    mf = d_mf
            mf_val = mf if mf is not None else 0
            if best_v is None or (mf_val, v) < (best_min_fix, best_v):
                best_v = v
                best_min_fix = mf_val

        assert best_v is not None
        return (best_neg_score, best_min_fix, 1, "", pkg[0], pkg[1], best_v, st["gen"])

    for pkg in sorted(active_pkgs):
        pkg_rels = releases.get(pkg)
        if not pkg_rels:
            continue
        pkg_advs = advs_by_pkg[pkg]
        dep_entries = deps_by_pkg[pkg]
        dep_entries.sort(key=lambda item: item[0])

        if not pkg_advs:
            # No advisories -> no open exposures can exist, but guard anyway
            continue

        adv_index, masks_sorted, rel_info = _build_pkg_mask_table(day, pkg_rels, pkg_advs)

        if pkg[0] == "plain":
            for dep_id, crit, current_ver, open_exps in dep_entries:
                res = _eval_dep_for_pkg(day, crit, current_ver, open_exps, adv_index, masks_sorted)
                if res is None:
                    continue
                net_gain, best_ver, min_fix, *_ = res
                heap.append((-net_gain, min_fix, 0, dep_id, pkg[0], pkg[1], best_ver, 0))
            continue

        # Non-plain ecosystem: evaluate per-dep stats and build shared candidate versions
        dep_records: list[tuple[str, int, Key, int, int, list[tuple[int, int]], list[tuple[int, int]]]] = []
        cand_set: set[Key] = set()

        for dep_id, crit, current_ver, open_exps in dep_entries:
            res = _eval_dep_for_pkg(day, crit, current_ver, open_exps, adv_index, masks_sorted)
            if res is None:
                continue
            net_gain, best_ver, _min_fix, open_mask, open_total_cur_w, overdue_open, open_items = res
            dep_records.append((dep_id, crit, current_ver, open_mask, open_total_cur_w, overdue_open, open_items))
            cand_set.add(best_ver)

            # Also include oldest closing release > current_ver for baseline/shared opportunities
            start_idx = bisect_right(pkg_rels, current_ver)
            for v in pkg_rels[start_idx:]:
                m, _ = rel_info[v]
                if (open_mask & ~m) != 0:
                    cand_set.add(v)
                    break

        if not dep_records:
            continue

        # Add minimal-step versions covering maximum reachable deployments in top low-penalty masks
        max_cur = max(rec[2] for rec in dep_records)
        for _t_val, vers, _mask in masks_sorted[:12]:
            # Oldest release in `vers` above the max reachable current_ver
            if vers[0] > max_cur:
                cand_set.add(vers[0])
            else:
                # Find largest current_ver < vers[-1]
                best_reach = None
                for rec in dep_records:
                    cv = rec[2]
                    if cv < vers[-1] and (best_reach is None or cv > best_reach):
                        best_reach = cv
                if best_reach is not None:
                    cand_set.add(vers[bisect_right(vers, best_reach)])

        # Deduplicate candidate versions that share the same mask AND same reachable deployment set:
        # keep the oldest version per (mask, reachable_count)
        cand_vs_raw = sorted(cand_set)
        cur_vers_sorted = sorted(rec[2] for rec in dep_records)
        seen_sig: set[tuple[int, int]] = set()
        cand_vs: list[Key] = []
        for v in cand_vs_raw:
            m, _ = rel_info[v]
            reach_cnt = bisect_left(cur_vers_sorted, v)
            sig = (m, reach_cnt)
            if sig not in seen_sig:
                seen_sig.add(sig)
                cand_vs.append(v)

        # Evaluate each candidate version against eligible dep_records, caching by (dep_idx, mask)
        cand_data: dict[Key, list[Any]] = {}
        dep_links: list[list[tuple[Key, int, int]]] = [[] for _ in range(len(dep_records))]
        gain_cache: dict[tuple[int, int], Optional[tuple[int, int]]] = {}

        for v in cand_vs:
            mask, t_val = rel_info[v]
            total_pos_gain = 0
            total_all_gain = 0
            pos_cnt = 0
            any_cnt = 0
            elig: list[tuple[int, int, int]] = []

            for dep_idx, (_dep_id, crit, current_ver, open_mask, open_total_cur_w, overdue_open, open_items) in enumerate(dep_records):
                if v <= current_ver:
                    continue
                cache_key = (dep_idx, mask)
                cached = gain_cache.get(cache_key)
                if cache_key not in gain_cache:
                    if (open_mask & ~mask) == 0:
                        gain_cache[cache_key] = None
                        continue
                    ov_stay = 0
                    if overdue_open:
                        for adv_i, diff_w in overdue_open:
                            if (mask >> adv_i) & 1:
                                ov_stay += diff_w
                    penalty = crit * t_val + ov_stay
                    d_gain = open_total_cur_w - penalty
                    d_mf: Optional[int] = None
                    for adv_i, fix_by in open_items:
                        if not ((mask >> adv_i) & 1):
                            if d_mf is None or fix_by < d_mf:
                                d_mf = fix_by
                    cached = (d_gain, d_mf if d_mf is not None else 0)
                    gain_cache[cache_key] = cached
                elif cached is None:
                    continue

                d_gain, d_mf_val = cached
                any_cnt += 1
                total_all_gain += d_gain
                if d_gain >= 0:
                    pos_cnt += 1
                    total_pos_gain += d_gain
                elig.append((dep_idx, d_gain, d_mf_val))
                dep_links[dep_idx].append((v, d_gain, d_mf_val))

            if any_cnt > 0:
                cand_data[v] = [total_pos_gain, total_all_gain, pos_cnt, any_cnt, 0, elig]

        if not cand_data:
            continue

        nonplain_state[pkg] = {
            "deps": dep_records,
            "cand_vs": [v for v in cand_vs if v in cand_data],
            "cand_data": cand_data,
            "dep_links": dep_links,
            "dep_assigned": [False] * len(dep_records),
            "rel_info": rel_info,
            "gen": 0,
        }
        entry = _compute_best_nonplain_entry(pkg)
        if entry is not None:
            heap.append(entry)

    heapq.heapify(heap)
    used_slots = 0

    while heap and used_slots < slots:
        neg_gain, _mf, is_nonplain, dep_id, eco, name, target_ver, gen = heapq.heappop(heap)
        pkg = (eco, name)

        if is_nonplain == 0:
            chosen[(dep_id, pkg)] = target_ver
            used_slots += 1
            continue

        st = nonplain_state[pkg]
        if gen != st["gen"]:
            continue

        cand_data = st["cand_data"]
        entry_data = cand_data.get(target_ver)
        if entry_data is None or entry_data[3] == 0:
            continue

        pos_cnt = entry_data[2]
        elig = entry_data[5]
        dep_records = st["deps"]
        dep_assigned = st["dep_assigned"]
        dep_links = st["dep_links"]

        # Assign all unassigned eligible deployments (only >= 0 if pos_cnt > 0; otherwise best/all)
        newly_assigned: list[int] = []
        for dep_idx, d_gain, _d_mf in elig:
            if dep_assigned[dep_idx]:
                continue
            if pos_cnt > 0 and d_gain < 0:
                continue
            dep_assigned[dep_idx] = True
            newly_assigned.append(dep_idx)
            d_id = dep_records[dep_idx][0]
            chosen[(d_id, pkg)] = target_ver

        if not newly_assigned:
            continue

        used_slots += 1
        mask, t_val = st["rel_info"][target_ver]
        chosen_shared.setdefault(pkg, []).append((target_ver, mask, t_val))
        del cand_data[target_ver]

        # Incremental update of remaining candidate versions for `pkg`
        for dep_idx in newly_assigned:
            for v_link, d_gain, _d_mf in dep_links[dep_idx]:
                cd = cand_data.get(v_link)
                if cd is None:
                    continue
                cd[1] -= d_gain
                cd[3] -= 1
                if d_gain >= 0:
                    cd[0] -= d_gain
                    cd[2] -= 1

        st["cand_vs"] = [v for v in st["cand_vs"] if v in cand_data and cand_data[v][3] > 0]

        st["gen"] += 1
        next_entry = _compute_best_nonplain_entry(pkg)
        if next_entry is not None:
            heapq.heappush(heap, next_entry)

    # Free-rider completion (Row 115 + R2b):
    # Any unassigned (dep, pkg) whose open exposure is closed by an already-planned
    # shared slot (pkg, target_ver) costs 0 slots and MUST be added even when slots are used up.
    for pkg, shared_list in chosen_shared.items():
        st = nonplain_state[pkg]
        dep_records = st["deps"]
        dep_assigned = st["dep_assigned"]
        for dep_idx, (dep_id, crit, current_ver, open_mask, open_total_cur_w, overdue_open, _open_items) in enumerate(dep_records):
            if dep_assigned[dep_idx]:
                continue
            best_free_gain: Optional[int] = None
            best_free_ver: Optional[Key] = None
            for target_ver, mask, t_val in shared_list:
                if target_ver <= current_ver:
                    continue
                if (open_mask & ~mask) == 0:
                    continue
                ov_stay = 0
                if overdue_open:
                    for adv_i, diff_w in overdue_open:
                        if (mask >> adv_i) & 1:
                            ov_stay += diff_w
                d_gain = open_total_cur_w - (crit * t_val + ov_stay)
                if best_free_gain is None or d_gain > best_free_gain or (
                    d_gain == best_free_gain and target_ver < best_free_ver
                ):
                    best_free_gain = d_gain
                    best_free_ver = target_ver
            if best_free_ver is not None:
                dep_assigned[dep_idx] = True
                chosen[(dep_id, pkg)] = best_free_ver

    return [(dep_id, pkg, ver) for (dep_id, pkg), ver in sorted(chosen.items())]
