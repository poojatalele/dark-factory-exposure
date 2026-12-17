from __future__ import annotations

import random
import sys
import time
from bisect import bisect_right
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from planner import Version, choose_upgrades


def _in_range(v: Version, rng: tuple[Optional[Version], Optional[Version]]) -> bool:
    intro, fixed = rng
    if intro is not None and v < intro:
        return False
    if fixed is not None and v >= fixed:
        return False
    return True


def _in_any_range(v: Version, ranges: list[tuple[Optional[Version], Optional[Version]]]) -> bool:
    return any(_in_range(v, r) for r in ranges)


def _fix_by_delta(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def _weight(day: int, crit: int, sev: int, fix_by: int, exploited_day: Optional[int]) -> int:
    exp_m = 10 if (exploited_day is not None and exploited_day <= day) else 1
    ov_m = 5 if day > fix_by else 1
    return crit * sev * exp_m * ov_m


def baseline_s14_choose_upgrades(
    day: int,
    slots: int,
    deployments: list[dict],
    releases: dict[str, list[Version]],
    advisories: dict[str, dict],
) -> list[tuple[str, str, Version]]:
    """Reference implementation of the §14 starting policy."""
    if slots <= 0:
        return []
    candidates = []
    for dep in deployments:
        dep_id = dep["deployment_id"]
        crit = dep["criticality"]
        pkgs = dep["packages"]
        for exp in dep["open"]:
            adv_id = exp["advisory_id"]
            pkg = exp["package"]
            cur = pkgs.get(pkg)
            if cur is None:
                continue
            adv = advisories[adv_id]
            rels = releases.get(pkg, [])
            idx = bisect_right(rels, cur)
            target = None
            for v in rels[idx:]:
                if not _in_any_range(v, adv["ranges"]):
                    target = v
                    break
            if target is None:
                continue
            w = _weight(day, crit, adv["severity"], exp["fix_by"], adv["exploited_day"])
            candidates.append((-w, dep_id, adv_id, pkg, target))
    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    chosen = set()
    out = []
    for _, dep_id, _, pkg, target in candidates:
        if (dep_id, pkg) in chosen:
            continue
        chosen.add((dep_id, pkg))
        out.append((dep_id, pkg, target))
        if len(out) == slots:
            break
    return out


def assert_rules_3_4(
    day: int,
    slots: int,
    deployments: list[dict],
    releases: dict[str, list[Version]],
    advisories: dict[str, dict],
    upgrades: list[tuple[str, str, Version]],
) -> None:
    assert len(upgrades) <= slots, f"too many upgrades: {len(upgrades)} > {slots}"
    dep_map = {d["deployment_id"]: d for d in deployments}
    seen_pairs: set[tuple[str, str]] = set()

    for dep_id, pkg, ver in upgrades:
        assert dep_id in dep_map, f"deployment {dep_id} not eligible on day {day}"
        dep = dep_map[dep_id]
        assert pkg in dep["packages"], f"{dep_id} does not run {pkg}"
        cur = dep["packages"][pkg]
        rels = releases.get(pkg, [])
        assert ver in rels, f"unreleased version {ver} for {pkg}"
        assert ver > cur, f"not newer: {ver} <= {cur}"
        pair = (dep_id, pkg)
        assert pair not in seen_pairs, f"duplicate pair {pair}"
        seen_pairs.add(pair)

        # Must close at least one open exposure on (dep_id, pkg)
        closes_any = False
        for exp in dep["open"]:
            if exp["package"] == pkg and not _in_any_range(ver, advisories[exp["advisory_id"]]["ranges"]):
                closes_any = True
                break
        assert closes_any, f"upgrade {(dep_id, pkg, ver)} closes no open exposure"

    if len(upgrades) < slots:
        # Rule 4: no remaining (dep, pkg) may have an allowed upgrade closing an open exposure
        for dep in deployments:
            dep_id = dep["deployment_id"]
            for exp in dep["open"]:
                pkg = exp["package"]
                if (dep_id, pkg) in seen_pairs:
                    continue
                cur = dep["packages"].get(pkg)
                if cur is None:
                    continue
                ranges = advisories[exp["advisory_id"]]["ranges"]
                for v in releases.get(pkg, []):
                    if v > cur and not _in_any_range(v, ranges):
                        raise AssertionError(
                            f"Rule 4 violated: {(dep_id, pkg, v)} could close {exp['advisory_id']} "
                            f"while {len(upgrades)} < {slots}"
                        )


def test_edge_cases() -> None:
    # 1. Zero slots
    deps = [
        {
            "deployment_id": "d1",
            "criticality": 5,
            "packages": {"libz": (1, 0, 0)},
            "open": [{"advisory_id": "A1", "package": "libz", "fix_by": 10}],
        }
    ]
    rels = {"libz": [(1, 0, 0), (1, 1, 0), (1, 2, 0)]}
    advs = {
        "A1": {
            "package": "libz",
            "ranges": [((1, 0, 0), (1, 2, 0))],
            "severity": 90,
            "likelihood": 500,
            "exploited_day": None,
        }
    }
    assert choose_upgrades(5, 0, deps, rels, advs) == []

    # 2. Avoids stepping into a second advisory range when a safer newer version exists
    advs_trap = {
        "A1": {
            "package": "libz",
            "ranges": [((1, 0, 0), (1, 1, 0))],
            "severity": 80,
            "likelihood": 200,
            "exploited_day": None,
        },
        "A2": {
            "package": "libz",
            "ranges": [((1, 1, 0), (1, 2, 0))],
            "severity": 95,
            "likelihood": 900,
            "exploited_day": 1,
        },
    }
    up = choose_upgrades(5, 1, deps, rels, advs_trap)
    assert up == [("d1", "libz", (1, 2, 0))], f"expected safe 1.2.0, got {up}"
    assert_rules_3_4(5, 1, deps, rels, advs_trap, up)

    # 3. Rule 4 holds even when every closing upgrade has negative net weight delta
    rels_only_trap = {"libz": [(1, 0, 0), (1, 1, 0)]}
    up_neg = choose_upgrades(5, 2, deps, rels_only_trap, advs_trap)
    assert up_neg == [("d1", "libz", (1, 1, 0))], f"Rule 4 requires taking closing upgrade: {up_neg}"
    assert_rules_3_4(5, 2, deps, rels_only_trap, advs_trap, up_neg)

    # 4. Multi-exposure aggregation: 1 slot picks pair closing 2 exposures (100) over 1 exposure (70)
    deps_multi = [
        {
            "deployment_id": "d1",
            "criticality": 1,
            "packages": {"liba": (1, 0, 0)},
            "open": [
                {"advisory_id": "A1", "package": "liba", "fix_by": 20},
                {"advisory_id": "A2", "package": "liba", "fix_by": 20},
            ],
        },
        {
            "deployment_id": "d2",
            "criticality": 1,
            "packages": {"libb": (1, 0, 0)},
            "open": [{"advisory_id": "B1", "package": "libb", "fix_by": 20}],
        },
    ]
    rels_multi = {
        "liba": [(1, 0, 0), (2, 0, 0)],
        "libb": [(1, 0, 0), (2, 0, 0)],
    }
    advs_multi = {
        "A1": {"package": "liba", "ranges": [((1, 0, 0), (2, 0, 0))], "severity": 50, "likelihood": 100, "exploited_day": None},
        "A2": {"package": "liba", "ranges": [((1, 0, 0), (2, 0, 0))], "severity": 50, "likelihood": 100, "exploited_day": None},
        "B1": {"package": "libb", "ranges": [((1, 0, 0), (2, 0, 0))], "severity": 70, "likelihood": 100, "exploited_day": None},
    }
    up_multi = choose_upgrades(5, 1, deps_multi, rels_multi, advs_multi)
    assert up_multi == [("d1", "liba", (2, 0, 0))], f"expected d1/liba (100 > 70), got {up_multi}"
    assert_rules_3_4(5, 1, deps_multi, rels_multi, advs_multi, up_multi)

    # 5. Unclosable exposure (fixed=None) yields fewer than slots without violating Rule 4
    advs_unfixable = {
        "A1": {"package": "libz", "ranges": [((1, 0, 0), None)], "severity": 95, "likelihood": 500, "exploited_day": 0}
    }
    up_empty = choose_upgrades(5, 3, deps, rels, advs_unfixable)
    assert up_empty == []
    assert_rules_3_4(5, 3, deps, rels, advs_unfixable, up_empty)

    # 6. Severity 0 exposure still closed when slots remain (Rule 4)
    advs_zero = {
        "A1": {"package": "libz", "ranges": [((1, 0, 0), (1, 1, 0))], "severity": 0, "likelihood": 0, "exploited_day": None}
    }
    up_zero = choose_upgrades(5, 1, deps, rels, advs_zero)
    assert up_zero == [("d1", "libz", (1, 1, 0))]
    assert_rules_3_4(5, 1, deps, rels, advs_zero, up_zero)

    # 7. Deterministic tie-breaking by (deployment_id, package)
    deps_tie = [
        {"deployment_id": "d2", "criticality": 2, "packages": {"pkgb": (1, 0, 0), "pkga": (1, 0, 0)},
         "open": [{"advisory_id": "X2", "package": "pkgb", "fix_by": 20}, {"advisory_id": "X1", "package": "pkga", "fix_by": 20}]},
        {"deployment_id": "d1", "criticality": 2, "packages": {"pkgb": (1, 0, 0)},
         "open": [{"advisory_id": "X2", "package": "pkgb", "fix_by": 20}]},
    ]
    rels_tie = {"pkga": [(1, 0, 0), (2, 0, 0)], "pkgb": [(1, 0, 0), (2, 0, 0)]}
    advs_tie = {
        "X1": {"package": "pkga", "ranges": [((1, 0, 0), (2, 0, 0))], "severity": 50, "likelihood": 10, "exploited_day": None},
        "X2": {"package": "pkgb", "ranges": [((1, 0, 0), (2, 0, 0))], "severity": 50, "likelihood": 10, "exploited_day": None},
    }
    assert choose_upgrades(5, 2, deps_tie, rels_tie, advs_tie) == [
        ("d1", "pkgb", (2, 0, 0)),
        ("d2", "pkga", (2, 0, 0)),
    ]


def simulate_quarter(
    seed: int,
    policy_fn,
    days: int = 90,
    slots_per_day: int = 12,
    open_ended_prob: float = 0.15,
) -> tuple[int, int]:
    """Simulate a 90-day quarter with random releases, advisories, exploits, and daily plans.
    Returns (quarter_loss, total_weight_closed_on_plans).
    """
    rng = random.Random(seed)
    pkgs = [f"pkg-{i:02d}" for i in range(25)]
    releases: dict[str, list[Version]] = {}
    for p in pkgs:
        releases[p] = [(1, m, 0) for m in range(1, 16)]

    deployments = []
    for d in range(60):
        win = sorted(rng.sample(range(7), rng.randint(2, 4)))
        dep_pkgs = {p: rng.choice(releases[p][:8]) for p in rng.sample(pkgs, 10)}
        deployments.append(
            {
                "deployment_id": f"dep-{d:03d}",
                "criticality": rng.randint(1, 5),
                "windows": win,
                "packages": dep_pkgs,
                "open": {},  # adv_id -> (pkg, opened_day, fix_by)
            }
        )

    advisories: dict[str, dict] = {}
    next_adv = 0
    quarter_loss = 0
    total_closed = 0

    def sync_exposures(cur_day: int) -> None:
        for dep in deployments:
            for adv_id, adv in advisories.items():
                pkg = adv["package"]
                ver = dep["packages"].get(pkg)
                exposed = ver is not None and _in_any_range(ver, adv["ranges"])
                if exposed and adv_id not in dep["open"]:
                    dep["open"][adv_id] = (pkg, cur_day, cur_day + _fix_by_delta(adv["severity"]))
                elif not exposed and adv_id in dep["open"]:
                    del dep["open"][adv_id]

    for day in range(days):
        # Publish 0-3 new releases
        for _ in range(rng.randint(0, 3)):
            p = rng.choice(pkgs)
            last = releases[p][-1]
            releases[p].append((last[0], last[1] + 1, 0))

        # Publish 1-2 advisories
        for _ in range(rng.randint(1, 2)):
            p = rng.choice(pkgs)
            rels = releases[p]
            ranges = []
            for _ in range(rng.randint(1, 2)):
                i_idx = rng.randint(0, max(0, len(rels) - 5))
                if rng.random() >= open_ended_prob:
                    f_idx = rng.randint(i_idx + 1, len(rels) - 1)
                    ranges.append((rels[i_idx], rels[f_idx]))
                else:
                    ranges.append((rels[i_idx], None))
            adv_id = f"ADV-{next_adv:04d}"
            next_adv += 1
            advisories[adv_id] = {
                "package": p,
                "ranges": ranges,
                "severity": rng.randint(10, 100),
                "likelihood": rng.randint(0, 1000),
                "exploited_day": None,
            }

        # Flag 0-1 advisory exploited
        if advisories and rng.random() < 0.25:
            cand_id = rng.choice(list(advisories.keys()))
            if advisories[cand_id]["exploited_day"] is None:
                advisories[cand_id]["exploited_day"] = day

        sync_exposures(day)

        eligible = []
        for dep in deployments:
            if (day % 7) in dep["windows"]:
                eligible.append(
                    {
                        "deployment_id": dep["deployment_id"],
                        "criticality": dep["criticality"],
                        "packages": dict(dep["packages"]),
                        "open": [
                            {"advisory_id": aid, "package": pkg, "fix_by": fb}
                            for aid, (pkg, _, fb) in dep["open"].items()
                        ],
                    }
                )

        upgrades = policy_fn(day, slots_per_day, eligible, releases, advisories)
        assert_rules_3_4(day, slots_per_day, eligible, releases, advisories, upgrades)

        dep_lookup = {d["deployment_id"]: d for d in deployments}
        for dep_id, pkg, ver in upgrades:
            dep = dep_lookup[dep_id]
            for aid, (epkg, _, fb) in list(dep["open"].items()):
                if epkg == pkg and not _in_any_range(ver, advisories[aid]["ranges"]):
                    total_closed += _weight(
                        day,
                        dep["criticality"],
                        advisories[aid]["severity"],
                        fb,
                        advisories[aid]["exploited_day"],
                    )
            dep["packages"][pkg] = ver

        sync_exposures(day)

        for dep in deployments:
            for aid, (_, _, fb) in dep["open"].items():
                adv = advisories[aid]
                quarter_loss += _weight(day, dep["criticality"], adv["severity"], fb, adv["exploited_day"])

    return quarter_loss, total_closed


def test_max_volume_performance() -> None:
    rng = random.Random(42)
    pkgs = [f"pkg-{i:03d}" for i in range(100)]
    releases = {p: [(1, j, 0) for j in range(30)] for p in pkgs}
    advisories = {}
    for a in range(600):
        p = pkgs[a % 100]
        i1 = rng.randint(0, 15)
        f1 = rng.randint(i1 + 1, 28)
        advisories[f"A-{a:04d}"] = {
            "package": p,
            "ranges": [(releases[p][i1], releases[p][f1])],
            "severity": rng.randint(10, 100),
            "likelihood": rng.randint(0, 1000),
            "exploited_day": 5 if a % 10 == 0 else None,
        }
    advs_for_pkg: dict[str, list[str]] = {p: [] for p in pkgs}
    for aid, adv in advisories.items():
        advs_for_pkg[adv["package"]].append(aid)

    deps = []
    for d in range(300):
        chosen_pkgs = rng.sample(pkgs, 30)
        dep_pkgs = {p: releases[p][rng.randint(0, 20)] for p in chosen_pkgs}
        open_list = []
        for p, v in dep_pkgs.items():
            for aid in advs_for_pkg[p]:
                if _in_any_range(v, advisories[aid]["ranges"]):
                    open_list.append({"advisory_id": aid, "package": p, "fix_by": 25})
        deps.append(
            {
                "deployment_id": f"dep-{d:03d}",
                "criticality": rng.randint(1, 5),
                "packages": dep_pkgs,
                "open": open_list,
            }
        )

    t0 = time.perf_counter()
    upgrades = choose_upgrades(30, 1000, deps, releases, advisories)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert_rules_3_4(30, 1000, deps, releases, advisories, upgrades)
    assert elapsed_ms < 100.0, f"max volume too slow: {elapsed_ms:.1f} ms"
    print(f"Max-volume (300x30, 3000 rels, 600 advs, slots=1000): {elapsed_ms:.2f} ms, {len(upgrades)} upgrades")

    # Adversarial single-package stress test: 300 deps, 3000 releases on 1 pkg, 600 advs on 1 pkg
    stress_rels = {"mono": [(1, j // 100, j % 100) for j in range(3000)]}
    stress_advs = {}
    for a in range(600):
        l_i = (a * 3) % 2500
        r_i = l_i + rng.randint(50, 450)
        stress_advs[f"SA-{a:04d}"] = {
            "package": "mono",
            "ranges": [(stress_rels["mono"][l_i], stress_rels["mono"][min(2999, r_i)])],
            "severity": rng.randint(1, 100),
            "likelihood": 100,
            "exploited_day": 1 if a % 20 == 0 else None,
        }
    stress_deps = []
    for d in range(300):
        v = stress_rels["mono"][rng.randint(0, 1500)]
        open_l = [
            {"advisory_id": aid, "package": "mono", "fix_by": 20}
            for aid, adv in stress_advs.items()
            if _in_any_range(v, adv["ranges"])
        ]
        stress_deps.append(
            {"deployment_id": f"sd-{d:03d}", "criticality": (d % 5) + 1, "packages": {"mono": v}, "open": open_l}
        )
    t1 = time.perf_counter()
    s_up = choose_upgrades(30, 300, stress_deps, stress_rels, stress_advs)
    stress_ms = (time.perf_counter() - t1) * 1000.0
    assert_rules_3_4(30, 300, stress_deps, stress_rels, stress_advs, s_up)
    assert stress_ms < 100.0, f"adversarial single-pkg stress too slow: {stress_ms:.1f} ms"
    print(f"Adversarial 1-pkg stress (300 deps, 3000 rels, 600 advs): {stress_ms:.2f} ms, {len(s_up)} upgrades")


def test_quarter_comparison() -> None:
    seeds = [1, 2, 3, 4, 5]
    print("--- Bounded advisories (slots=8) ---")
    for seed in seeds:
        base_loss, base_closed = simulate_quarter(seed, baseline_s14_choose_upgrades, slots_per_day=8, open_ended_prob=0.0)
        imp_loss, imp_closed = simulate_quarter(seed, choose_upgrades, slots_per_day=8, open_ended_prob=0.0)
        pct = 100.0 * (base_loss - imp_loss) / base_loss if base_loss else 0.0
        print(
            f"seed={seed}: baseline_loss={base_loss:,} (closed={base_closed:,}) | "
            f"improved_loss={imp_loss:,} (closed={imp_closed:,}) | reduction={pct:.2f}%"
        )
        assert imp_loss < base_loss, f"bounded seed {seed}: improved loss {imp_loss} not < baseline {base_loss}"

    print("--- Mixed advisories (15% open-ended, slots=12) ---")
    for seed in seeds:
        base_loss, base_closed = simulate_quarter(seed, baseline_s14_choose_upgrades, slots_per_day=12, open_ended_prob=0.15)
        imp_loss, imp_closed = simulate_quarter(seed, choose_upgrades, slots_per_day=12, open_ended_prob=0.15)
        pct = 100.0 * (base_loss - imp_loss) / base_loss if base_loss else 0.0
        print(
            f"seed={seed}: baseline_loss={base_loss:,} (closed={base_closed:,}) | "
            f"improved_loss={imp_loss:,} (closed={imp_closed:,}) | reduction={pct:.2f}%"
        )
        assert imp_loss < base_loss, f"mixed seed {seed}: improved loss {imp_loss} not < baseline {base_loss}"


def test_slot_budget_comparison() -> None:
    print("--- Single-day net weight closed per slot budget (60 deps x 15 pkgs, 120 advs) ---")
    for slots in (5, 15, 30, 60):
        base_sum = 0
        imp_sum = 0
        for seed in (1, 2, 3, 4, 5):
            rng = random.Random(1000 * slots + seed)
            pkgs = [f"pkg-{i:02d}" for i in range(25)]
            releases = {p: [(1, m, 0) for m in range(1, 20)] for p in pkgs}
            advisories = {}
            for a in range(120):
                p = rng.choice(pkgs)
                i_idx = rng.randint(0, 10)
                f_idx = rng.randint(i_idx + 1, 17)
                advisories[f"A-{a:03d}"] = {
                    "package": p,
                    "ranges": [(releases[p][i_idx], releases[p][f_idx])],
                    "severity": rng.randint(10, 100),
                    "likelihood": rng.randint(0, 1000),
                    "exploited_day": 5 if rng.random() < 0.15 else None,
                }
            deps = []
            for d in range(60):
                dep_pkgs = {p: rng.choice(releases[p][:12]) for p in rng.sample(pkgs, 15)}
                open_list = []
                for p, v in dep_pkgs.items():
                    for aid, adv in advisories.items():
                        if adv["package"] == p and _in_any_range(v, adv["ranges"]):
                            open_list.append({"advisory_id": aid, "package": p, "fix_by": rng.randint(5, 45)})
                deps.append(
                    {
                        "deployment_id": f"dep-{d:03d}",
                        "criticality": rng.randint(1, 5),
                        "packages": dep_pkgs,
                        "open": open_list,
                    }
                )

            def net_closed(upgrades: list[tuple[str, str, Version]]) -> int:
                dep_map = {d["deployment_id"]: d for d in deps}
                total = 0
                for dep_id, pkg, ver in upgrades:
                    d = dep_map[dep_id]
                    open_aids = {e["advisory_id"]: e["fix_by"] for e in d["open"] if e["package"] == pkg}
                    for aid, fb in open_aids.items():
                        if not _in_any_range(ver, advisories[aid]["ranges"]):
                            a = advisories[aid]
                            total += _weight(20, d["criticality"], a["severity"], fb, a["exploited_day"])
                    for aid, adv in advisories.items():
                        if adv["package"] == pkg and aid not in open_aids and _in_any_range(ver, adv["ranges"]):
                            total -= _weight(20, d["criticality"], adv["severity"], 20 + 1000, adv["exploited_day"])
                return total

            b_up = baseline_s14_choose_upgrades(20, slots, deps, releases, advisories)
            i_up = choose_upgrades(20, slots, deps, releases, advisories)
            assert_rules_3_4(20, slots, deps, releases, advisories, i_up)
            bw = net_closed(b_up)
            iw = net_closed(i_up)
            assert iw >= bw, f"slots={slots} seed={seed}: {iw} < {bw}"
            base_sum += bw
            imp_sum += iw
        gain = 100.0 * (imp_sum - base_sum) / base_sum if base_sum else 0.0
        print(f"slots={slots:2d} (5 seeds sum): baseline={base_sum:,} | improved={imp_sum:,} | gain=+{gain:.2f}%")


if __name__ == "__main__":
    test_edge_cases()
    test_max_volume_performance()
    test_slot_budget_comparison()
    test_quarter_comparison()
    print("ALL PLANNER TESTS PASSED")
