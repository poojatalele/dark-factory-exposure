from __future__ import annotations

from bisect import bisect_left, bisect_right
from typing import Optional

Version = tuple[int, int, int]
Range = tuple[Optional[Version], Optional[Version]]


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


def choose_upgrades(
    day: int,
    slots: int,
    deployments: list[dict],
    releases: dict[str, list[Version]],
    advisories: dict[str, dict],
) -> list[tuple[str, str, Version]]:
    """Select up to `slots` upgrades on `day` to minimize quarter loss while
    strictly satisfying §1 rules 3 and 4.

    Strategy:
    - Group open exposures by (deployment_id, package), because one slot upgrades a
      (deployment, package) pair and can close multiple open exposures simultaneously.
    - For each pair, consider all released versions newer than the running version that
      close at least one open exposure, and maximize net weight reduction on `day`:
        (weight of open exposures closed) - (weight of non-open advisories newly entered).
    - Break ties for equal net weight reduction in favor of the smallest version step
      (oldest safe version > current_ver) so deployments avoid unnecessary exposure to
      future open-ended regressions while still clearing all known advisories.
    - Rank (deployment, package) candidates by net weight reduction descending, then
      earliest fix_by among closed exposures ascending (urgency), then deterministic
      (deployment_id, package).
    - Negative net-gain closing upgrades remain at the tail so Rule 4 is always satisfied
      when slots exceed positive-gain candidates.
    """
    if slots <= 0 or not deployments:
        return []

    active_pkgs: set[str] = set()
    dep_entries: list[tuple[str, int, dict[str, Version], dict[str, list[tuple[str, int]]]]] = []

    for dep in deployments:
        open_list = dep["open"]
        if not open_list:
            continue
        packages: dict[str, Version] = dep["packages"]
        open_by_pkg: dict[str, list[tuple[str, int]]] = {}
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
        if open_by_pkg:
            dep_entries.append((dep["deployment_id"], dep["criticality"], packages, open_by_pkg))

    if not active_pkgs:
        return []

    advs_by_pkg: dict[str, list[tuple[str, dict]]] = {pkg: [] for pkg in active_pkgs}
    for adv_id, adv in advisories.items():
        pkg = adv["package"]
        if pkg in advs_by_pkg:
            advs_by_pkg[pkg].append((adv_id, adv))

    # Precompute per-package mask table:
    #   adv_index: {adv_id: (idx, unit_w)}
    #   masks_sorted: list[(T_val, vers_asc, mask)] sorted by T_val asc, oldest version asc
    pkg_data: dict[
        str,
        tuple[
            dict[str, tuple[int, int]],
            list[tuple[int, list[Version], int]],
        ],
    ] = {}

    for pkg in active_pkgs:
        pkg_rels = releases.get(pkg)
        if not pkg_rels:
            continue
        pkg_advs = advs_by_pkg[pkg]
        if not pkg_advs:
            continue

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
        vers_by_mask: dict[int, list[Version]] = {}
        t_by_mask: dict[int, int] = {}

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
            bucket = vers_by_mask.get(cur_mask)
            if bucket is None:
                vers_by_mask[cur_mask] = [pkg_rels[idx]]
                t_by_mask[cur_mask] = cur_t
            else:
                bucket.append(pkg_rels[idx])

        masks_sorted = [
            (t_by_mask[m], vers, m) for m, vers in vers_by_mask.items()
        ]
        masks_sorted.sort(key=lambda item: (item[0], item[1][0]))
        pkg_data[pkg] = (adv_index, masks_sorted)

    if not pkg_data:
        return []

    candidates: list[tuple[int, int, str, str, Version]] = []

    for dep_id, crit, packages, open_by_pkg in dep_entries:
        for pkg, open_exps in open_by_pkg.items():
            pdata = pkg_data.get(pkg)
            if pdata is None:
                continue
            adv_index, masks_sorted = pdata
            current_ver = packages[pkg]

            open_mask = 0
            open_total_cur_w = 0
            overdue_open: list[tuple[int, int]] = []
            open_items: list[tuple[int, int]] = []

            for adv_id, fix_by in open_exps:
                adv_i, unit_w = adv_index[adv_id]
                open_mask |= (1 << adv_i)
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
            best_ver: Optional[Version] = None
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
                        or cand_ver < best_ver  # type: ignore[operator]
                    ):
                        best_penalty = penalty
                        best_ver = cand_ver
                        best_mask = mask

            if best_ver is None or best_penalty is None:
                continue

            net_gain = open_total_cur_w - best_penalty

            min_closed_fix_by: Optional[int] = None
            for adv_i, fix_by in open_items:
                if not ((best_mask >> adv_i) & 1):
                    if min_closed_fix_by is None or fix_by < min_closed_fix_by:
                        min_closed_fix_by = fix_by

            candidates.append(
                (
                    -net_gain,
                    min_closed_fix_by if min_closed_fix_by is not None else 0,
                    dep_id,
                    pkg,
                    best_ver,
                )
            )

    candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    return [(dep_id, pkg, ver) for _, _, dep_id, pkg, ver in candidates[:slots]]
