from __future__ import annotations

from bisect import bisect_right
from typing import Optional

Version = tuple[int, int, int]
Range = tuple[Optional[Version], Optional[Version]]


def _in_range(version: Version, rng: Range) -> bool:
    introduced, fixed = rng
    if introduced is not None and version < introduced:
        return False
    if fixed is not None and version >= fixed:
        return False
    return True


def _in_any_range(version: Version, ranges: list[Range]) -> bool:
    for rng in ranges:
        if _in_range(version, rng):
            return True
    return False


def _exposure_weight(
    day: int,
    criticality: int,
    severity: int,
    fix_by: int,
    exploited_day: Optional[int],
) -> int:
    exploited_mult = 10 if (exploited_day is not None and exploited_day <= day) else 1
    overdue_mult = 5 if day > fix_by else 1
    return criticality * severity * exploited_mult * overdue_mult


def choose_upgrades(
    day: int,
    slots: int,
    deployments: list[dict],
    releases: dict[str, list[Version]],
    advisories: dict[str, dict],
) -> list[tuple[str, str, Version]]:
    """Select up to `slots` upgrades on `day` using the §14 starting policy."""
    if slots <= 0:
        return []

    candidates: list[tuple[int, str, str, str, Version]] = []

    for dep in deployments:
        dep_id: str = dep["deployment_id"]
        criticality: int = dep["criticality"]
        packages: dict[str, Version] = dep["packages"]

        for exp in dep["open"]:
            adv_id: str = exp["advisory_id"]
            pkg: str = exp["package"]
            fix_by: int = exp["fix_by"]

            current_ver = packages.get(pkg)
            if current_ver is None:
                continue

            adv = advisories[adv_id]
            ranges: list[Range] = adv["ranges"]
            pkg_releases = releases.get(pkg)
            if not pkg_releases:
                continue

            idx = bisect_right(pkg_releases, current_ver)
            target_ver: Optional[Version] = None
            for cand_ver in pkg_releases[idx:]:
                if not _in_any_range(cand_ver, ranges):
                    target_ver = cand_ver
                    break

            if target_ver is None:
                continue

            weight = _exposure_weight(
                day=day,
                criticality=criticality,
                severity=adv["severity"],
                fix_by=fix_by,
                exploited_day=adv["exploited_day"],
            )
            candidates.append((-weight, dep_id, adv_id, pkg, target_ver))

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))

    chosen_pairs: set[tuple[str, str]] = set()
    upgrades: list[tuple[str, str, Version]] = []

    for _, dep_id, _, pkg, target_ver in candidates:
        pair = (dep_id, pkg)
        if pair in chosen_pairs:
            continue
        chosen_pairs.add(pair)
        upgrades.append((dep_id, pkg, target_ver))
        if len(upgrades) == slots:
            break

    return upgrades
