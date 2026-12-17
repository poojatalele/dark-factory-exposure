from __future__ import annotations

import random
import sys
import time
from bisect import bisect_right
from pathlib import Path
from typing import Any, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.planner import Key, PkgKey, choose_upgrades
from app.versions import in_ranges, parse_version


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


def baseline_s2_choose_upgrades(
    day: int,
    slots: int,
    deployments: list[dict],
    releases: dict[PkgKey, list[Key]],
    advisories: dict[str, dict],
) -> list[tuple[str, PkgKey, Key]]:
    """Reference Stage-2 starting policy (spec 'A starting policy', ledger 116)."""
    if slots <= 0:
        return []
    ranked = []
    for dep in deployments:
        for exp in dep["open"]:
            pkg = exp["package"]
            if pkg in dep["packages"]:
                adv = advisories[exp["advisory_id"]]
                w = _weight(day, dep["criticality"], adv["severity"], exp["fix_by"], adv["exploited_day"])
                ranked.append((-w, dep["deployment_id"], exp["advisory_id"], pkg, dep["packages"][pkg]))
    ranked.sort(key=lambda item: item[:3])

    chosen: dict[tuple[str, PkgKey], Key] = {}
    shared_slots: set[tuple[PkgKey, Key]] = set()
    used = 0
    for _, dep_id, adv_id, pkg, running in ranked:
        if (dep_id, pkg) in chosen:
            continue
        versions = releases.get(pkg, [])
        ranges = advisories[adv_id]["ranges"]
        for key in versions[bisect_right(versions, running):]:
            if in_ranges(key, ranges):
                continue
            joins_shared = pkg[0] != "plain" and (pkg, key) in shared_slots
            cost = 0 if joins_shared else 1
            if used + cost > slots:
                continue
            chosen[(dep_id, pkg)] = key
            used += cost
            if pkg[0] != "plain":
                shared_slots.add((pkg, key))
            break
    return [(dep_id, pkg, key) for (dep_id, pkg), key in sorted(chosen.items())]


def count_slots_v2(upgrades: list[tuple[str, PkgKey, Key]]) -> int:
    used = 0
    shared: set[tuple[PkgKey, Key]] = set()
    for _dep_id, pkg, key in upgrades:
        if pkg[0] == "plain":
            used += 1
        elif (pkg, key) not in shared:
            shared.add((pkg, key))
            used += 1
    return used


def assert_rules_3_4_v2(
    day: int,
    slots: int,
    deployments: list[dict],
    releases: dict[PkgKey, list[Key]],
    advisories: dict[str, dict],
    upgrades: list[tuple[str, PkgKey, Key]],
) -> None:
    used = count_slots_v2(upgrades)
    assert used <= slots, f"slot budget exceeded: {used} > {slots}"
    dep_map = {d["deployment_id"]: d for d in deployments}
    seen_pairs: set[tuple[str, PkgKey]] = set()
    shared_chosen: set[tuple[PkgKey, Key]] = set()

    for dep_id, pkg, key in upgrades:
        assert dep_id in dep_map, f"deployment {dep_id} not eligible on day {day}"
        dep = dep_map[dep_id]
        assert pkg in dep["packages"], f"{dep_id} does not run {pkg}"
        cur = dep["packages"][pkg]
        rels = releases.get(pkg, [])
        assert key in rels, f"unreleased version for {pkg}"
        assert key > cur, f"not newer for {(dep_id, pkg)}"
        pair = (dep_id, pkg)
        assert pair not in seen_pairs, f"duplicate upgrade for {pair}"
        seen_pairs.add(pair)
        if pkg[0] != "plain":
            shared_chosen.add((pkg, key))

        closes_any = any(
            exp["package"] == pkg and not in_ranges(key, advisories[exp["advisory_id"]]["ranges"])
            for exp in dep["open"]
        )
        assert closes_any, f"upgrade {(dep_id, pkg, key)} closes no open exposure"

    # Row 115: free-riders on already-planned shared slots cost 0 and MUST be added even when slots full
    for dep in deployments:
        dep_id = dep["deployment_id"]
        for exp in dep["open"]:
            pkg = exp["package"]
            if (dep_id, pkg) in seen_pairs or pkg[0] == "plain":
                continue
            cur = dep["packages"].get(pkg)
            if cur is None:
                continue
            ranges = advisories[exp["advisory_id"]]["ranges"]
            for chosen_pkg, chosen_key in shared_chosen:
                if chosen_pkg == pkg and chosen_key > cur and not in_ranges(chosen_key, ranges):
                    raise AssertionError(
                        f"Row 115 violated: {(dep_id, pkg)} could join shared slot {chosen_key} for 0 slots"
                    )

    if used < slots:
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
                for k in releases.get(pkg, []):
                    if k > cur and not in_ranges(k, ranges):
                        raise AssertionError(
                            f"Rule 4 violated: {(dep_id, pkg)} could close {exp['advisory_id']} while {used} < {slots}"
                        )


def _k(eco: str, text: str) -> Key:
    res = parse_version(eco, text)
    assert res is not None, f"invalid {eco} version: {text}"
    return res


def test_edge_cases() -> None:
    # 1. Ecosystem isolation: same package name in plain and heron do not share slots or advisories
    p_plain = ("plain", "libz")
    p_heron = ("heron", "libz")
    deps = [
        {
            "deployment_id": "d1",
            "criticality": 3,
            "packages": {p_plain: _k("plain", "1.0.0"), p_heron: _k("heron", "1.0")},
            "open": [
                {"advisory_id": "A_PLAIN", "package": p_plain, "fix_by": 20},
                {"advisory_id": "A_HERON", "package": p_heron, "fix_by": 20},
            ],
        },
        {
            "deployment_id": "d2",
            "criticality": 3,
            "packages": {p_plain: _k("plain", "1.0.0"), p_heron: _k("heron", "1.0")},
            "open": [
                {"advisory_id": "A_PLAIN", "package": p_plain, "fix_by": 20},
                {"advisory_id": "A_HERON", "package": p_heron, "fix_by": 20},
            ],
        },
    ]
    rels = {
        p_plain: [_k("plain", "1.0.0"), _k("plain", "1.1.0")],
        p_heron: [_k("heron", "1.0"), _k("heron", "1.0.1")],
    }
    advs = {
        "A_PLAIN": {
            "package": p_plain,
            "ranges": [(_k("plain", "1.0.0"), _k("plain", "1.1.0"))],
            "severity": 60,
            "likelihood": 100,
            "exploited_day": None,
        },
        "A_HERON": {
            "package": p_heron,
            "ranges": [(_k("heron", "1.0"), _k("heron", "1.0.1"))],
            "severity": 60,
            "likelihood": 100,
            "exploited_day": None,
        },
    }
    assert choose_upgrades(5, 0, deps, rels, advs) == []
    up1 = choose_upgrades(5, 1, deps, rels, advs)
    assert up1 == [("d1", p_heron, _k("heron", "1.0.1")), ("d2", p_heron, _k("heron", "1.0.1"))], up1
    assert count_slots_v2(up1) == 1
    assert_rules_3_4_v2(5, 1, deps, rels, advs, up1)

    # 2. Shared slot picks newer version covering BOTH deployments over minimal-step covering only one
    p_wren = ("wren", "core")
    deps_wren = [
        {
            "deployment_id": "d1",
            "criticality": 2,
            "packages": {p_wren: _k("wren", "1.0.0")},
            "open": [{"advisory_id": "W1", "package": p_wren, "fix_by": 30}],
        },
        {
            "deployment_id": "d2",
            "criticality": 2,
            "packages": {p_wren: _k("wren", "1.1.0")},
            "open": [{"advisory_id": "W2", "package": p_wren, "fix_by": 30}],
        },
    ]
    rels_wren = {p_wren: [_k("wren", "1.0.0"), _k("wren", "1.1.0"), _k("wren", "1.2.0-rc.1"), _k("wren", "1.2.0")]}
    advs_wren = {
        "W1": {
            "package": p_wren,
            "ranges": [(_k("wren", "1.0.0"), _k("wren", "1.1.0"))],
            "severity": 50,
            "likelihood": 100,
            "exploited_day": None,
        },
        "W2": {
            "package": p_wren,
            "ranges": [(_k("wren", "1.1.0"), _k("wren", "1.2.0"))],
            "severity": 50,
            "likelihood": 100,
            "exploited_day": None,
        },
    }
    up_wren = choose_upgrades(5, 1, deps_wren, rels_wren, advs_wren)
    assert up_wren == [
        ("d1", p_wren, _k("wren", "1.2.0")),
        ("d2", p_wren, _k("wren", "1.2.0")),
    ], up_wren
    assert_rules_3_4_v2(5, 1, deps_wren, rels_wren, advs_wren, up_wren)

    # 3. Free-rider with negative net_gain MUST still join an already-chosen shared slot even at slots=1
    p_crane = ("crane", "curl")
    deps_fr = [
        {
            "deployment_id": "d1",
            "criticality": 5,
            "packages": {p_crane: _k("crane", "1.0~a-1")},
            "open": [{"advisory_id": "C1", "package": p_crane, "fix_by": 10}],
        },
        {
            "deployment_id": "d2",
            "criticality": 1,
            "packages": {p_crane: _k("crane", "1.0-1")},
            "open": [{"advisory_id": "C2", "package": p_crane, "fix_by": 100}],
        },
    ]
    rels_fr = {p_crane: [_k("crane", "1.0~a-1"), _k("crane", "1.0-1"), _k("crane", "1.1-1")]}
    advs_fr = {
        "C1": {
            "package": p_crane,
            "ranges": [(_k("crane", "1.0~a-1"), _k("crane", "1.1-1"))],
            "severity": 95,
            "likelihood": 500,
            "exploited_day": 1,
        },
        "C2": {
            "package": p_crane,
            "ranges": [(_k("crane", "1.0-1"), _k("crane", "1.1-1"))],
            "severity": 10,
            "likelihood": 10,
            "exploited_day": None,
        },
        "C_TRAP": {
            "package": p_crane,
            "ranges": [(_k("crane", "1.1-1"), None)],
            "severity": 90,
            "likelihood": 100,
            "exploited_day": None,
        },
    }
    up_fr = choose_upgrades(5, 1, deps_fr, rels_fr, advs_fr)
    assert up_fr == [
        ("d1", p_crane, _k("crane", "1.1-1")),
        ("d2", p_crane, _k("crane", "1.1-1")),
    ], up_fr
    assert_rules_3_4_v2(5, 1, deps_fr, rels_fr, advs_fr, up_fr)

    # 4. Already-chosen shared slot must NOT be double-charged a slot when remaining deployments join
    deps_no_double = [
        {
            "deployment_id": "d1",
            "criticality": 5,
            "packages": {p_crane: _k("crane", "1.0-1")},
            "open": [{"advisory_id": "C1", "package": p_crane, "fix_by": 10}],
        },
        {
            "deployment_id": "d2",
            "criticality": 1,
            "packages": {p_crane: _k("crane", "1.0-1")},
            "open": [{"advisory_id": "C2", "package": p_crane, "fix_by": 100}],
        },
        {
            "deployment_id": "d3",
            "criticality": 3,
            "packages": {p_plain: _k("plain", "1.0.0")},
            "open": [{"advisory_id": "P1", "package": p_plain, "fix_by": 20}],
        },
    ]
    rels_nd = {
        p_crane: [_k("crane", "1.0-1"), _k("crane", "1.1-1")],
        p_plain: [_k("plain", "1.0.0"), _k("plain", "1.1.0")],
    }
    advs_nd = {
        "C1": {
            "package": p_crane,
            "ranges": [(_k("crane", "1.0-1"), _k("crane", "1.1-1"))],
            "severity": 95,
            "likelihood": 500,
            "exploited_day": 1,
        },
        "C2": {
            "package": p_crane,
            "ranges": [(_k("crane", "1.0-1"), _k("crane", "1.1-1"))],
            "severity": 10,
            "likelihood": 10,
            "exploited_day": None,
        },
        "C_TRAP": {
            "package": p_crane,
            "ranges": [(_k("crane", "1.1-1"), None)],
            "severity": 80,
            "likelihood": 100,
            "exploited_day": None,
        },
        "P1": {
            "package": p_plain,
            "ranges": [(_k("plain", "1.0.0"), _k("plain", "1.1.0"))],
            "severity": 50,
            "likelihood": 100,
            "exploited_day": None,
        },
    }
    up_nd = choose_upgrades(5, 2, deps_no_double, rels_nd, advs_nd)
    assert count_slots_v2(up_nd) == 2
    assert len(up_nd) == 3, f"expected d1+d2 on crane (1 slot) and d3 on plain (1 slot), got {up_nd}"
    assert_rules_3_4_v2(5, 2, deps_no_double, rels_nd, advs_nd, up_nd)

    # 5. Output deterministic and sorted by (deployment_id, ecosystem, package)
    assert up_nd == sorted(up_nd, key=lambda x: (x[0], x[1][0], x[1][1]))


def _make_version_key(eco: str, idx: int) -> Key:
    if eco == "plain":
        return _k("plain", f"1.{idx // 20}.{idx % 20}")
    if eco == "wren":
        major = 1 + idx // 40
        minor = (idx // 4) % 10
        sub = idx % 4
        if sub == 0:
            return _k("wren", f"{major}.{minor}.0-alpha.1")
        if sub == 1:
            return _k("wren", f"{major}.{minor}.0-rc.2+b{idx}")
        return _k("wren", f"{major}.{minor}.{sub}")
    if eco == "heron":
        major = 1 + idx // 15
        minor = idx % 15
        return _k("heron", f"{major}.{minor}")
    return _k("crane", f"1.{idx // 10}-{idx % 10}")


def single_day_net_gain(
    day: int,
    slots: int,
    deployments: list[dict],
    releases: dict[PkgKey, list[Key]],
    advisories: dict[str, dict],
    policy_fn,
) -> int:
    upgrades = policy_fn(day, slots, deployments, releases, advisories)
    dep_map = {d["deployment_id"]: d for d in deployments}
    advs_by_pkg: dict[PkgKey, list[tuple[str, dict]]] = {}
    for adv_id, adv in advisories.items():
        advs_by_pkg.setdefault(adv["package"], []).append((adv_id, adv))
    gain = 0
    for dep_id, pkg, new_ver in upgrades:
        dep = dep_map[dep_id]
        crit = dep["criticality"]
        open_map = {e["advisory_id"]: e["fix_by"] for e in dep["open"] if e["package"] == pkg}
        for adv_id, fix_by in open_map.items():
            adv = advisories[adv_id]
            if not in_ranges(new_ver, adv["ranges"]):
                gain += _weight(day, crit, adv["severity"], fix_by, adv["exploited_day"])
        for adv_id, adv in advs_by_pkg.get(pkg, ()):
            if adv_id not in open_map and in_ranges(new_ver, adv["ranges"]):
                gain -= _weight(day, crit, adv["severity"], day + _fix_by_delta(adv["severity"]), adv["exploited_day"])
    return gain


def simulate_quarter(
    seed: int,
    num_deps: int = 80,
    num_pkgs: int = 30,
    pkgs_per_dep: int = 12,
    slots_per_day: int = 6,
    shared_heavy: bool = False,
    open_ended_prob: float = 0.15,
) -> tuple[int, int]:
    rng = random.Random(seed)
    ecos = ("plain", "wren", "heron", "crane")
    pkgs: list[PkgKey] = []
    for p in range(num_pkgs):
        eco = ecos[1 + (p % 3)] if shared_heavy else ecos[p % 4]
        pkgs.append((eco, f"pkg-{p:02d}"))

    all_releases: dict[PkgKey, list[Key]] = {
        pkg: [_make_version_key(pkg[0], i) for i in range(18)] for pkg in pkgs
    }

    def init_fleet():
        deps = []
        for d in range(num_deps):
            chosen_pkgs = rng.sample(pkgs, pkgs_per_dep) if not shared_heavy else pkgs[:pkgs_per_dep]
            dep_pkgs = {pkg: all_releases[pkg][rng.randint(0, 6)] for pkg in chosen_pkgs}
            deps.append(
                {
                    "deployment_id": f"dep-{d:03d}",
                    "criticality": rng.randint(1, 5),
                    "windows": rng.sample(range(7), rng.randint(2, 5)),
                    "packages": dep_pkgs,
                    "open": {},
                }
            )
        return deps

    rng_state = rng.getstate()
    events_by_day: dict[int, list[tuple[str, Any]]] = {d: [] for d in range(90)}
    published_rels: dict[PkgKey, list[Key]] = {pkg: list(all_releases[pkg][:8]) for pkg in pkgs}

    adv_counter = 0
    for day in range(90):
        if day % 3 == 0:
            for pkg in rng.sample(pkgs, min(5, len(pkgs))):
                idx = 8 + (day // 3) % 10
                events_by_day[day].append(("rel", (pkg, all_releases[pkg][idx])))
        for _ in range(rng.randint(1, 3)):
            pkg = rng.choice(pkgs)
            rels = all_releases[pkg]
            i_idx = rng.randint(0, 7)
            if rng.random() < open_ended_prob:
                rngs = [(rels[i_idx], None)]
            else:
                f_idx = rng.randint(i_idx + 1, min(len(rels) - 1, i_idx + 7))
                rngs = [(rels[i_idx], rels[f_idx])]
            sev = rng.choice([25, 45, 75, 95])
            adv_id = f"ADV-{adv_counter:04d}"
            adv_counter += 1
            exp_day = (day + rng.randint(2, 15)) if rng.random() < 0.2 else None
            events_by_day[day].append(
                (
                    "adv",
                    (
                        adv_id,
                        {
                            "package": pkg,
                            "ranges": rngs,
                            "severity": sev,
                            "likelihood": rng.randint(50, 900),
                            "exploited_day": None,
                            "_future_exploited_day": exp_day,
                        },
                    ),
                )
            )

    def run_policy(policy_fn) -> int:
        rng.setstate(rng_state)
        deps = init_fleet()
        rels_live = {pkg: list(v) for pkg, v in published_rels.items()}
        advs_live: dict[str, dict] = {}
        total_loss = 0

        for day in range(90):
            for kind, payload in events_by_day[day]:
                if kind == "rel":
                    pkg, ver = payload
                    if ver not in rels_live[pkg]:
                        rels_live[pkg].append(ver)
                        rels_live[pkg].sort()
                else:
                    adv_id, adv_tmpl = payload
                    adv_rec = {
                        "package": adv_tmpl["package"],
                        "ranges": adv_tmpl["ranges"],
                        "severity": adv_tmpl["severity"],
                        "likelihood": adv_tmpl["likelihood"],
                        "exploited_day": None,
                        "_future_exploited_day": adv_tmpl["_future_exploited_day"],
                    }
                    advs_live[adv_id] = adv_rec
                    pkg = adv_rec["package"]
                    for dep in deps:
                        v = dep["packages"].get(pkg)
                        if v is not None and in_ranges(v, adv_rec["ranges"]):
                            dep["open"][adv_id] = {
                                "advisory_id": adv_id,
                                "package": pkg,
                                "fix_by": day + _fix_by_delta(adv_rec["severity"]),
                            }
            for adv in advs_live.values():
                if adv["_future_exploited_day"] is not None and day >= adv["_future_exploited_day"]:
                    adv["exploited_day"] = adv["_future_exploited_day"]

            eligible = [
                {
                    "deployment_id": d["deployment_id"],
                    "criticality": d["criticality"],
                    "packages": dict(d["packages"]),
                    "open": list(d["open"].values()),
                }
                for d in deps
                if (day % 7) in d["windows"]
            ]
            upgrades = policy_fn(day, slots_per_day, eligible, rels_live, advs_live)
            if policy_fn is choose_upgrades:
                assert_rules_3_4_v2(day, slots_per_day, eligible, rels_live, advs_live, upgrades)

            dep_by_id = {d["deployment_id"]: d for d in deps}
            for dep_id, pkg, new_ver in upgrades:
                dep = dep_by_id[dep_id]
                dep["packages"][pkg] = new_ver
                for adv_id, adv in advs_live.items():
                    if adv["package"] != pkg:
                        continue
                    exposed = in_ranges(new_ver, adv["ranges"])
                    if exposed and adv_id not in dep["open"]:
                        dep["open"][adv_id] = {
                            "advisory_id": adv_id,
                            "package": pkg,
                            "fix_by": day + _fix_by_delta(adv["severity"]),
                        }
                    elif not exposed and adv_id in dep["open"]:
                        del dep["open"][adv_id]

            for dep in deps:
                for adv_id, exp in dep["open"].items():
                    adv = advs_live[adv_id]
                    total_loss += _weight(day, dep["criticality"], adv["severity"], exp["fix_by"], adv["exploited_day"])

        return total_loss

    return run_policy(baseline_s2_choose_upgrades), run_policy(choose_upgrades)


def test_single_day_and_quarter_and_perf() -> None:
    print("Single-day net weight closed per slot budget (60 deps x 15 pkgs, 120 advs, 5 seeds):")
    for slots_budget in (2, 5, 10, 20):
        b_tot = i_tot = 0
        for seed in range(1, 6):
            rng = random.Random(100 + seed)
            ecos = ("plain", "wren", "heron", "crane")
            pkgs = [(ecos[p % 4], f"pkg-{p:02d}") for p in range(30)]
            rels = {pkg: [_make_version_key(pkg[0], r) for r in range(12)] for pkg in pkgs}
            advs = {}
            for a in range(120):
                pkg = rng.choice(pkgs)
                lo = rng.randint(0, 5)
                hi = rng.randint(lo + 1, 11)
                advs[f"A-{a:03d}"] = {
                    "package": pkg,
                    "ranges": [(rels[pkg][lo], rels[pkg][hi])],
                    "severity": rng.choice([25, 50, 75, 95]),
                    "likelihood": 300,
                    "exploited_day": 5 if a % 5 == 0 else None,
                }
            advs_by_pkg: dict[PkgKey, list[str]] = {pkg: [] for pkg in pkgs}
            for aid, adv in advs.items():
                advs_by_pkg[adv["package"]].append(aid)
            deps = []
            for d in range(60):
                cp = rng.sample(pkgs, 15)
                dp = {}
                op = []
                for pkg in cp:
                    cur = rels[pkg][rng.randint(0, 4)]
                    dp[pkg] = cur
                    for aid in advs_by_pkg[pkg]:
                        if in_ranges(cur, advs[aid]["ranges"]):
                            op.append({"advisory_id": aid, "package": pkg, "fix_by": 20 if d % 3 else 5})
                deps.append({"deployment_id": f"d-{d:02d}", "criticality": rng.randint(1, 5), "packages": dp, "open": op})
            b_tot += single_day_net_gain(10, slots_budget, deps, rels, advs, baseline_s2_choose_upgrades)
            i_tot += single_day_net_gain(10, slots_budget, deps, rels, advs, choose_upgrades)
        pct = (i_tot - b_tot) * 100.0 / b_tot
        print(f"  slots={slots_budget:2d}: baseline={b_tot:,} -> improved={i_tot:,} ({pct:+.2f}%)")
        assert i_tot > b_tot

    print("\nQuarter-loss comparison (Stage-2 baseline vs improved, 5 seeds each):")
    for label, kwargs in [
        ("mixed-ecosystems (slots=3)", {"shared_heavy": False, "slots_per_day": 3}),
        ("shared-slot-heavy (30 pkgs, slots=3)", {"shared_heavy": True, "slots_per_day": 3, "num_pkgs": 30, "pkgs_per_dep": 12}),
        ("bounded-advisories (slots=4)", {"shared_heavy": False, "slots_per_day": 4, "open_ended_prob": 0.0}),
    ]:
        base_sum = imp_sum = 0
        for seed in (1, 2, 3, 4, 5):
            b, imp = simulate_quarter(seed, **kwargs)
            base_sum += b
            imp_sum += imp
            pct = (imp - b) * 100.0 / b
            print(f"  {label} seed={seed}: {b:,} -> {imp:,} ({pct:+.2f}%)")
        tot_pct = (imp_sum - base_sum) * 100.0 / base_sum
        print(f"  {label} TOTAL: {base_sum:,} -> {imp_sum:,} ({tot_pct:+.2f}%)")
        assert imp_sum < base_sum, f"{label} total did not improve: {imp_sum} >= {base_sum}"

    # Max volume benchmark: 300 deps x 30 pkgs, 3000 releases across 100 pkgs, 600 advisories, slots=1000
    rng = random.Random(42)
    ecos = ("plain", "wren", "heron", "crane")
    pkgs = [(ecos[i % 4], f"pkg-{i:03d}") for i in range(100)]
    rels = {pkg: [_make_version_key(pkg[0], r) for r in range(30)] for pkg in pkgs}
    advs = {}
    for a in range(600):
        pkg = pkgs[a % 100]
        r_list = rels[pkg]
        i_idx = rng.randint(0, 15)
        f_idx = rng.randint(i_idx + 1, 29)
        advs[f"ADV-{a:04d}"] = {
            "package": pkg,
            "ranges": [(r_list[i_idx], r_list[f_idx])],
            "severity": rng.randint(10, 100),
            "likelihood": rng.randint(1, 1000),
            "exploited_day": 5 if a % 5 == 0 else None,
        }
    deps = []
    advs_by_pkg: dict[PkgKey, list[str]] = {pkg: [] for pkg in pkgs}
    for adv_id, adv in advs.items():
        advs_by_pkg[adv["package"]].append(adv_id)
    for d in range(300):
        chosen_pkgs = rng.sample(pkgs, 30)
        dep_pkgs = {}
        open_list = []
        for pkg in chosen_pkgs:
            cur = rels[pkg][rng.randint(0, 10)]
            dep_pkgs[pkg] = cur
            for adv_id in advs_by_pkg[pkg]:
                if in_ranges(cur, advs[adv_id]["ranges"]):
                    open_list.append({"advisory_id": adv_id, "package": pkg, "fix_by": 25})
        deps.append({"deployment_id": f"dep-{d:03d}", "criticality": rng.randint(1, 5), "packages": dep_pkgs, "open": open_list})

    t0 = time.perf_counter()
    up_max = choose_upgrades(15, 1000, deps, rels, advs)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(f"\nMax volume (300x30, 3000 rels, 600 advs, slots=1000): {elapsed_ms:.2f} ms ({len(up_max)} upgrades, {count_slots_v2(up_max)} slots)")
    assert_rules_3_4_v2(15, 1000, deps, rels, advs, up_max)
    assert elapsed_ms < 100.0, f"too slow at max volume: {elapsed_ms:.2f} ms"

    # Adversarial single-package stress (300 deps, 3000 releases on 1 crane pkg, 600 advs)
    big_pkg = ("crane", "mono")
    big_rels = {big_pkg: [_k("crane", f"1.{r // 50}-{r % 50}") for r in range(3000)]}
    big_advs = {}
    for a in range(600):
        lo = rng.randint(0, 2000)
        hi = rng.randint(lo + 1, 2999)
        big_advs[f"BIG-{a:04d}"] = {
            "package": big_pkg,
            "ranges": [(big_rels[big_pkg][lo], big_rels[big_pkg][hi])],
            "severity": rng.randint(10, 100),
            "likelihood": 500,
            "exploited_day": 1 if a % 4 == 0 else None,
        }
    big_deps = []
    for d in range(300):
        cur = big_rels[big_pkg][rng.randint(0, 500)]
        open_list = []
        for adv_id, adv in big_advs.items():
            if in_ranges(cur, adv["ranges"]):
                open_list.append({"advisory_id": adv_id, "package": big_pkg, "fix_by": 20})
        big_deps.append({"deployment_id": f"dep-{d:03d}", "criticality": (d % 5) + 1, "packages": {big_pkg: cur}, "open": open_list})

    t1 = time.perf_counter()
    up_big = choose_upgrades(15, 1000, big_deps, big_rels, big_advs)
    big_ms = (time.perf_counter() - t1) * 1000.0
    print(f"Adversarial single-package crane (300 deps, 3000 rels, 600 advs): {big_ms:.2f} ms ({len(up_big)} upgrades, {count_slots_v2(up_big)} slots)")
    assert_rules_3_4_v2(15, 1000, big_deps, big_rels, big_advs, up_big)
    assert big_ms < 100.0, f"too slow on adversarial single package: {big_ms:.2f} ms"


if __name__ == "__main__":
    test_edge_cases()
    test_single_day_and_quarter_and_perf()
    print("\nALL PLANNER V2 TESTS PASSED!")
