from __future__ import annotations

import itertools
import random
import sys
import time
from bisect import bisect_right
from pathlib import Path
from typing import Any, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.planner import Key, PkgKey, Req, choose_upgrades
from app.versions import in_range, in_ranges, parse_version


def _k(eco: str, text: str) -> Key:
    res = parse_version(eco, text)
    assert res is not None, f"invalid {eco} version: {text}"
    return res


def _weight(day: int, crit: int, sev: int, fix_by: int, exploited_day: Optional[int]) -> int:
    exp_m = 10 if (exploited_day is not None and exploited_day <= day) else 1
    ov_m = 5 if day > fix_by else 1
    return crit * sev * exp_m * ov_m


def count_slots_v3(upgrades: list[tuple[str, PkgKey, Key]]) -> int:
    used = 0
    shared: set[tuple[PkgKey, Key]] = set()
    for _dep_id, pkg, key in upgrades:
        if pkg[0] == "plain":
            used += 1
        elif (pkg, key) not in shared:
            shared.add((pkg, key))
            used += 1
    return used


def ref_rule3_holds(
    running: dict[PkgKey, Key],
    upgrades: dict[PkgKey, Key],
    requires: dict[tuple[PkgKey, Key], list[Req]],
) -> bool:
    """Independent reference checker for Ledger 207 Rule 3 (a) and (b)."""
    final = dict(running)
    final.update(upgrades)
    for pkg, new_ver in upgrades.items():
        for req_pkg, lo, hi in requires.get((pkg, new_ver), ()):
            if req_pkg not in final or not in_range(final[req_pkg], (lo, hi)):
                return False
    for other_pkg, other_ver in final.items():
        if other_pkg in upgrades:
            continue
        for req_pkg, lo, hi in requires.get((other_pkg, other_ver), ()):
            if req_pkg in upgrades and not in_range(final[req_pkg], (lo, hi)):
                return False
    return True


def assert_rules_v3(
    day: int,
    slots: int,
    deployments: list[dict],
    releases: dict[PkgKey, list[Key]],
    advisories: dict[str, dict],
    requires: dict[tuple[PkgKey, Key], list[Req]],
    upgrades: list[tuple[str, PkgKey, Key]],
    check_rule4_bruteforce: bool = False,
) -> None:
    assert upgrades == sorted(upgrades, key=lambda x: (x[0], x[1][0], x[1][1])), "not sorted"
    used = count_slots_v3(upgrades)
    assert used <= slots, f"slot budget exceeded: {used} > {slots}"

    dep_map = {d["deployment_id"]: d for d in deployments}
    dep_planned: dict[str, dict[PkgKey, Key]] = {d["deployment_id"]: {} for d in deployments}
    shared_chosen: set[tuple[PkgKey, Key]] = set()

    for dep_id, pkg, key in upgrades:
        assert dep_id in dep_map, f"unknown/ineligible deployment {dep_id}"
        dep = dep_map[dep_id]
        assert pkg in dep["packages"], f"{dep_id} does not run {pkg}"
        cur = dep["packages"][pkg]
        rels = releases.get(pkg, ())
        assert key in rels, f"target {(pkg, key)} not released/non-yanked"
        assert key > cur, f"target {(dep_id, pkg)} not strictly newer"
        assert pkg not in dep_planned[dep_id], f"duplicate upgrade for {(dep_id, pkg)}"
        dep_planned[dep_id][pkg] = key
        if pkg[0] != "plain":
            shared_chosen.add((pkg, key))

    for dep_id, planned in dep_planned.items():
        if planned:
            assert ref_rule3_holds(dep_map[dep_id]["packages"], planned, requires), (
                f"Rule 3 violated on {dep_id}: {planned}"
            )

    if not check_rule4_bruteforce:
        return

    rem_slots = slots - used
    for dep in deployments:
        dep_id = dep["deployment_id"]
        running = dep["packages"]
        planned = dep_planned[dep_id]
        unplanned_open = [e for e in dep["open"] if e["package"] not in planned]
        if not unplanned_open:
            continue

        # Enumerate ALL upgrade assignments S disjoint from `planned`
        rem_pkgs = [p for p in running if p not in planned]
        choices_per_pkg: list[list[Optional[Key]]] = []
        for p in rem_pkgs:
            cur = running[p]
            newer = [v for v in releases.get(p, ()) if v > cur]
            choices_per_pkg.append([None] + newer)

        for combo in itertools.product(*choices_per_pkg):
            cand_s = {p: v for p, v in zip(rem_pkgs, combo) if v is not None}
            if not cand_s:
                continue
            cost = 0
            for p, v in cand_s.items():
                if p[0] == "plain" or (p, v) not in shared_chosen:
                    cost += 1
            if cost > rem_slots:
                continue
            # Must close at least one open exposure on this deployment
            closes_open = any(
                exp["package"] in cand_s
                and not in_ranges(cand_s[exp["package"]], advisories[exp["advisory_id"]]["ranges"])
                for exp in unplanned_open
            )
            if not closes_open:
                continue
            combined = dict(planned)
            combined.update(cand_s)
            if ref_rule3_holds(running, combined, requires):
                raise AssertionError(
                    f"Rule 4 violated on {dep_id}: set {cand_s} (cost {cost} <= rem {rem_slots}) "
                    f"is Rule-3-valid and closes an open exposure!"
                )


def ref_starting_policy_bruteforce(
    day: int,
    slots: int,
    deployments: list[dict],
    releases: dict[PkgKey, list[Key]],
    advisories: dict[str, dict],
    requires: dict[tuple[PkgKey, Key], list[Req]],
) -> list[tuple[str, PkgKey, Key]]:
    """Literal, brute-force reference for the Stage 3 starting policy (ledger 209)."""
    if slots <= 0 or not deployments:
        return []
    dep_map = {d["deployment_id"]: d for d in deployments}
    ranked = []
    for dep in deployments:
        for exp in dep["open"]:
            pkg = exp["package"]
            if pkg in dep["packages"]:
                adv = advisories[exp["advisory_id"]]
                w = _weight(day, dep["criticality"], adv["severity"], exp["fix_by"], adv["exploited_day"])
                ranked.append((-w, dep["deployment_id"], exp["advisory_id"], pkg))
    ranked.sort(key=lambda item: item[:3])

    chosen: dict[tuple[str, PkgKey], Key] = {}
    dep_planned: dict[str, dict[PkgKey, Key]] = {d["deployment_id"]: {} for d in deployments}
    shared_slots: set[tuple[PkgKey, Key]] = set()
    used_slots = 0

    def slot_cost(pkg: PkgKey, key: Key) -> int:
        if pkg[0] != "plain" and (pkg, key) in shared_slots:
            return 0
        return 1

    def commit(dep_id: str, up_map: dict[PkgKey, Key]) -> None:
        nonlocal used_slots
        for p, k in up_map.items():
            used_slots += slot_cost(p, k)
            if p[0] != "plain":
                shared_slots.add((p, k))
            dep_planned[dep_id][p] = k
            chosen[(dep_id, p)] = k

    while True:
        # One walk is a full pass over the list; walk again while a pass adds something
        added_single = False
        for _, dep_id, adv_id, pkg in ranked:
            if (dep_id, pkg) in chosen:
                continue
            running = dep_map[dep_id]["packages"]
            cur = running[pkg]
            ranges = advisories[adv_id]["ranges"]
            for k in releases.get(pkg, ()):
                if k <= cur or in_ranges(k, ranges):
                    continue
                if used_slots + slot_cost(pkg, k) > slots:
                    continue
                cand = dict(dep_planned[dep_id])
                cand[pkg] = k
                if ref_rule3_holds(running, cand, requires):
                    commit(dep_id, {pkg: k})
                    added_single = True
                    break
        if added_single:
            continue

        # Walk added nothing -> first exposure closable by fewest-upgrades Rule-3 set
        added_set = False
        rem_slots = slots - used_slots
        for _, dep_id, adv_id, pkg in ranked:
            if (dep_id, pkg) in chosen:
                continue
            running = dep_map[dep_id]["packages"]
            planned = dep_planned[dep_id]
            ranges = advisories[adv_id]["ranges"]
            rem_pkgs = [p for p in running if p not in planned and p != pkg]
            target_opts = [
                k for k in releases.get(pkg, ()) if k > running[pkg] and not in_ranges(k, ranges)
            ]
            best_set: Optional[dict[PkgKey, Key]] = None
            for size in range(1, len(rem_pkgs) + 2):
                for extra_pkgs in itertools.combinations(rem_pkgs, size - 1):
                    pkg_tuple = (pkg,) + extra_pkgs
                    opt_lists = [target_opts] + [
                        [k for k in releases.get(ep, ()) if k > running[ep]]
                        for ep in extra_pkgs
                    ]
                    if any(not ol for ol in opt_lists):
                        continue
                    for vals in itertools.product(*opt_lists):
                        cand_s = dict(zip(pkg_tuple, vals))
                        cost = sum(slot_cost(p, v) for p, v in cand_s.items())
                        if cost > rem_slots:
                            continue
                        combined = dict(planned)
                        combined.update(cand_s)
                        if ref_rule3_holds(running, combined, requires):
                            best_set = cand_s
                            break
                    if best_set is not None:
                        break
                if best_set is not None:
                    break
            if best_set is not None:
                commit(dep_id, best_set)
                added_set = True
                break
        if not added_set:
            break

    return [
        (dep_id, pkg, key)
        for (dep_id, pkg), key in sorted(chosen.items(), key=lambda x: (x[0][0], x[0][1]))
    ]


def test_spec_libz_api_worker_example() -> None:
    p_libz = ("plain", "libz")
    p_api = ("plain", "api")
    p_worker = ("plain", "worker")

    rels = {
        p_libz: [_k("plain", "1.0.0"), _k("plain", "1.1.0"), _k("plain", "2.0.0")],
        p_api: [_k("plain", "1.0.0"), _k("plain", "2.0.0")],
        p_worker: [_k("plain", "1.0.0"), _k("plain", "2.0.0")],
    }
    requires = {
        (p_api, _k("plain", "1.0.0")): [(p_libz, None, _k("plain", "1.1.0"))],
        (p_worker, _k("plain", "1.0.0")): [(p_libz, None, _k("plain", "1.1.0"))],
        (p_api, _k("plain", "2.0.0")): [(p_libz, _k("plain", "1.1.0"), _k("plain", "2.0.0"))],
        (p_worker, _k("plain", "2.0.0")): [(p_libz, _k("plain", "1.1.0"), None)],
    }
    advs = {
        "ADV-LIBZ": {
            "package": p_libz,
            "ranges": [(_k("plain", "1.0.0"), _k("plain", "1.1.0"))],
            "severity": 80,
            "likelihood": 500,
            "exploited_day": None,
        }
    }
    deps = [
        {
            "deployment_id": "d1",
            "criticality": 3,
            "packages": {
                p_libz: _k("plain", "1.0.0"),
                p_api: _k("plain", "1.0.0"),
                p_worker: _k("plain", "1.0.0"),
            },
            "open": [{"advisory_id": "ADV-LIBZ", "package": p_libz, "fix_by": 20}],
        }
    ]

    # 2 slots -> cannot upgrade all 3 together -> empty
    assert choose_upgrades(1, 2, deps, rels, advs, requires) == []
    assert_rules_v3(1, 2, deps, rels, advs, requires, [], check_rule4_bruteforce=True)

    # 3 slots -> must pick the 3-upgrade set with libz 1.1.0 (NOT libz 2.0.0!)
    up3 = choose_upgrades(1, 3, deps, rels, advs, requires)
    assert up3 == [
        ("d1", p_api, _k("plain", "2.0.0")),
        ("d1", p_libz, _k("plain", "1.1.0")),
        ("d1", p_worker, _k("plain", "2.0.0")),
    ], up3
    assert_rules_v3(1, 3, deps, rels, advs, requires, up3, check_rule4_bruteforce=True)


def test_rule3_and_rule4_edge_cases() -> None:
    # 1. Untouched broken requirements between unchanged packages are NOT checked;
    #    missing required package on an upgraded package IS rejected;
    #    yanked running version's requires ARE enforced.
    p_a = ("plain", "a")
    p_b = ("plain", "b")
    p_c = ("plain", "c")
    p_d = ("plain", "d")
    p_missing = ("plain", "missing")

    rels = {
        p_a: [_k("plain", "1.0.0"), _k("plain", "1.1.0"), _k("plain", "2.0.0")],
        p_b: [_k("plain", "1.0.0")],
        # p_c 1.0.0 is yanked (omitted from releases), 2.0.0 is released
        p_c: [_k("plain", "2.0.0")],
        p_d: [_k("plain", "1.0.0"), _k("plain", "2.0.0")],
    }
    requires = {
        # Broken untouched requirement: b 1.0.0 requires d >= 2.0.0 (currently d=1.0.0)
        (p_b, _k("plain", "1.0.0")): [(p_d, _k("plain", "2.0.0"), None)],
        # a 1.1.0 requires missing package -> invalid
        (p_a, _k("plain", "1.1.0")): [(p_missing, None, None)],
        # a 2.0.0 has no requirements
        (p_a, _k("plain", "2.0.0")): [],
        # Yanked running p_c 1.0.0 requires a < 2.0.0 -> upgrading a->2.0.0 forces c->2.0.0
        (p_c, _k("plain", "1.0.0")): [(p_a, None, _k("plain", "2.0.0"))],
    }
    advs = {
        "ADV-A": {
            "package": p_a,
            "ranges": [(_k("plain", "1.0.0"), _k("plain", "1.1.0"))],
            "severity": 90,
            "likelihood": 500,
            "exploited_day": None,
        }
    }
    deps = [
        {
            "deployment_id": "d1",
            "criticality": 5,
            "packages": {
                p_a: _k("plain", "1.0.0"),
                p_b: _k("plain", "1.0.0"),
                p_c: _k("plain", "1.0.0"),  # yanked
                p_d: _k("plain", "1.0.0"),
            },
            "open": [{"advisory_id": "ADV-A", "package": p_a, "fix_by": 10}],
        }
    ]
    # 1 slot: cannot upgrade both a and c (and a 1.1.0 needs missing pkg)
    assert choose_upgrades(1, 1, deps, rels, advs, requires) == []
    # 2 slots: upgrades a->2.0.0 and c->2.0.0, ignoring untouched b->d mismatch
    up = choose_upgrades(1, 2, deps, rels, advs, requires)
    assert up == [("d1", p_a, _k("plain", "2.0.0")), ("d1", p_c, _k("plain", "2.0.0"))], up
    assert_rules_v3(1, 2, deps, rels, advs, requires, up, check_rule4_bruteforce=True)

    # 2. Shared slot 0-cost multi-upgrade set when rem_slots == 0!
    p_w1 = ("wren", "w1")
    p_w2 = ("wren", "w2")
    rels_w = {
        p_w1: [_k("wren", "1.0.0"), _k("wren", "2.0.0")],
        p_w2: [_k("wren", "1.0.0"), _k("wren", "2.0.0")],
    }
    reqs_w = {
        (p_w1, _k("wren", "2.0.0")): [(p_w2, _k("wren", "2.0.0"), None)],
    }
    advs_w = {
        "AW1": {"package": p_w1, "ranges": [(_k("wren", "1.0.0"), _k("wren", "2.0.0"))], "severity": 95, "likelihood": 100, "exploited_day": None},
        "AW2": {"package": p_w2, "ranges": [(_k("wren", "1.0.0"), _k("wren", "2.0.0"))], "severity": 50, "likelihood": 100, "exploited_day": None},
    }
    deps_w = [
        {
            "deployment_id": "d1",
            "criticality": 5,
            "packages": {p_w1: _k("wren", "1.0.0"), p_w2: _k("wren", "1.0.0")},
            "open": [{"advisory_id": "AW1", "package": p_w1, "fix_by": 10}],
        },
        {
            "deployment_id": "d2",
            "criticality": 1,
            "packages": {p_w1: _k("wren", "1.0.0"), p_w2: _k("wren", "1.0.0")},
            "open": [{"advisory_id": "AW1", "package": p_w1, "fix_by": 10}],
        },
    ]
    # 2 slots total: d1 spends 2 slots for {w1: 2.0.0, w2: 2.0.0}, d2 gets BOTH for 0 extra slots!
    up_w = choose_upgrades(1, 2, deps_w, rels_w, advs_w, reqs_w)
    assert len(up_w) == 4, up_w
    assert count_slots_v3(up_w) == 2
    assert_rules_v3(1, 2, deps_w, rels_w, advs_w, reqs_w, up_w, check_rule4_bruteforce=True)


def test_bruteforce_random_graphs() -> None:
    rng = random.Random(202603)
    ecos = ("plain", "wren", "heron", "crane")

    for trial in range(120):
        num_pkgs = rng.randint(3, 5)
        pkgs = [(ecos[(trial + i) % 4], f"p{i}") for i in range(num_pkgs)]
        rels: dict[PkgKey, list[Key]] = {}
        all_vers: dict[PkgKey, list[Key]] = {}
        for p in pkgs:
            eco = p[0]
            if eco == "plain":
                vs = [_k(eco, f"1.{r}.0") for r in range(4)]
            elif eco == "wren":
                vs = [_k(eco, f"1.{r}.0-rc.1" if r == 1 else f"1.{r}.0") for r in range(4)]
            elif eco == "heron":
                vs = [_k(eco, f"1.{r}") for r in range(4)]
            else:
                vs = [_k(eco, f"1.{r}-1") for r in range(4)]
            all_vers[p] = vs
            # Occasionally yank a middle release
            rels[p] = [v for idx, v in enumerate(vs) if not (idx == 1 and rng.random() < 0.15)]

        requires: dict[tuple[PkgKey, Key], list[Req]] = {}
        for p in pkgs:
            others = [q for q in pkgs if q != p]
            for v in all_vers[p]:
                entries = []
                for q in rng.sample(others, rng.randint(0, min(2, len(others)))):
                    vs_q = all_vers[q]
                    lo_i = rng.randint(0, len(vs_q) - 1) if rng.random() < 0.7 else None
                    if rng.random() < 0.5:
                        hi_i = rng.randint(lo_i + 1, len(vs_q)) if lo_i is not None and lo_i + 1 < len(vs_q) else None
                    else:
                        hi_i = None
                    lo_k = vs_q[lo_i] if lo_i is not None else None
                    hi_k = vs_q[hi_i] if hi_i is not None and hi_i < len(vs_q) else None
                    if lo_k is not None and hi_k is not None and not (lo_k < hi_k):
                        hi_k = None
                    entries.append((q, lo_k, hi_k))
                if entries:
                    requires[(p, v)] = entries

        advs: dict[str, dict] = {}
        for a in range(rng.randint(2, 5)):
            p = rng.choice(pkgs)
            vs_p = all_vers[p]
            i_idx = rng.randint(0, 1)
            f_idx = rng.randint(i_idx + 1, 3)
            advs[f"ADV-{a}"] = {
                "package": p,
                "ranges": [(vs_p[i_idx], vs_p[f_idx])],
                "severity": rng.choice([30, 60, 85, 95]),
                "likelihood": 300,
                "exploited_day": 3 if rng.random() < 0.25 else None,
            }

        deps = []
        for d in range(rng.randint(1, 3)):
            dep_pkgs = {p: all_vers[p][rng.randint(0, 1)] for p in rng.sample(pkgs, rng.randint(3, num_pkgs))}
            open_list = []
            for aid, adv in advs.items():
                p = adv["package"]
                if p in dep_pkgs and in_ranges(dep_pkgs[p], adv["ranges"]):
                    open_list.append({"advisory_id": aid, "package": p, "fix_by": rng.randint(5, 25)})
            deps.append({
                "deployment_id": f"dep-{d}",
                "criticality": rng.randint(1, 5),
                "packages": dep_pkgs,
                "open": open_list,
            })

        slots = rng.randint(0, 6)
        got = choose_upgrades(10, slots, deps, rels, advs, requires)
        ref = ref_starting_policy_bruteforce(10, slots, deps, rels, advs, requires)
        assert_rules_v3(10, slots, deps, rels, advs, requires, got, check_rule4_bruteforce=True)
        assert got == ref, f"trial {trial} mismatch:\n  got={got}\n  ref={ref}"


def test_max_volume_with_dependencies() -> None:
    rng = random.Random(42)
    ecos = ("plain", "wren", "heron", "crane")
    # 36 packages across 4 ecosystems -> 3000 releases (~83 each), each dep runs 30 of 36 pkgs
    pkgs = [(ecos[i % 4], f"pkg-{i:03d}") for i in range(36)]

    def make_ver(eco: str, r: int) -> Key:
        if eco == "plain":
            return _k(eco, f"1.{r // 10}.{r % 10}")
        if eco == "wren":
            return _k(eco, f"1.{r // 10}.{r % 10}")
        if eco == "heron":
            return _k(eco, f"1.{r}")
        return _k(eco, f"1.{r // 10}-{r % 10}")

    rels = {pkg: [make_ver(pkg[0], r) for r in range(83)] for pkg in pkgs}
    # Create tight clusters of 3 packages per ecosystem so deployments commonly run full clusters
    # and require 2-3 upgrades together, plus cross-links (up to 10 requires/release)
    eco_groups: dict[str, list[PkgKey]] = {e: [p for p in pkgs if p[0] == e] for e in ecos}
    requires: dict[tuple[PkgKey, Key], list[Req]] = {}
    for pkg in pkgs:
        siblings = [q for q in eco_groups[pkg[0]] if q != pkg]
        for idx, ver in enumerate(rels[pkg]):
            # Depend on up to 2 immediate neighbors at moderate version windows
            chosen_reqs = siblings[: min(3, len(siblings))]
            entries = []
            for j, q in enumerate(chosen_reqs):
                if idx >= 40:
                    lo_i = max(0, idx - 25)
                else:
                    lo_i = 0
                lo_k = rels[q][lo_i]
                hi_k = rels[q][min(82, idx + 30)] if (j == 0 and idx < 45) else None
                entries.append((q, lo_k, hi_k))
            requires[(pkg, ver)] = entries

    advs = {}
    for a in range(600):
        pkg = pkgs[a % len(pkgs)]
        r_list = rels[pkg]
        i_idx = rng.randint(0, 25)
        f_idx = rng.randint(i_idx + 1, 55)
        advs[f"ADV-{a:04d}"] = {
            "package": pkg,
            "ranges": [(r_list[i_idx], r_list[f_idx])],
            "severity": rng.randint(10, 100),
            "likelihood": 300,
            "exploited_day": 5 if a % 5 == 0 else None,
        }

    advs_by_pkg: dict[PkgKey, list[str]] = {pkg: [] for pkg in pkgs}
    for adv_id, adv in advs.items():
        advs_by_pkg[adv["package"]].append(adv_id)

    deps = []
    for d in range(300):
        chosen_pkgs = rng.sample(pkgs, 30)
        dep_pkgs = {}
        open_list = []
        for pkg in chosen_pkgs:
            cur = rels[pkg][rng.randint(0, 20)]
            dep_pkgs[pkg] = cur
            for adv_id in advs_by_pkg[pkg]:
                if in_ranges(cur, advs[adv_id]["ranges"]):
                    open_list.append({"advisory_id": adv_id, "package": pkg, "fix_by": 25})
        deps.append({
            "deployment_id": f"dep-{d:03d}",
            "criticality": rng.randint(1, 5),
            "packages": dep_pkgs,
            "open": open_list,
        })

    t0 = time.perf_counter()
    up_max = choose_upgrades(15, 1000, deps, rels, advs, requires)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(
        f"Max volume feasible deps (300 deps x 30 pkgs, ~3000 rels, 600 advs, slots=1000): "
        f"{elapsed_ms:.2f} ms ({len(up_max)} upgrades, {count_slots_v3(up_max)} slots)"
    )
    assert len(up_max) > 100, f"expected many upgrades, got {len(up_max)}"
    assert_rules_v3(15, 1000, deps, rels, advs, requires, up_max, check_rule4_bruteforce=False)
    assert elapsed_ms < 900.0, f"too slow at max volume: {elapsed_ms:.2f} ms"

    # Adversarial 300 deps x 30 plain pkgs (10 requires per release, forced 3-upgrade chains, slots=1000)
    plain_pkgs = [("plain", f"p{i:02d}") for i in range(30)]
    plain_rels = {p: [_k("plain", f"1.{r}.0") for r in range(100)] for p in plain_pkgs}
    plain_reqs: dict[tuple[PkgKey, Key], list[Req]] = {}
    for idx_p, p in enumerate(plain_pkgs):
        # Each pkg requires the next 10 pkgs (wrap around in 3-cycles at every version >= 1.10.0)
        targets = [plain_pkgs[(idx_p + off) % 30] for off in range(1, 11)]
        for r, v in enumerate(plain_rels[p]):
            if r >= 10:
                plain_reqs[(p, v)] = [(t, plain_rels[t][min(99, r)], None) for t in targets]
            else:
                plain_reqs[(p, v)] = [(t, None, plain_rels[t][15]) for t in targets[:3]]
    plain_advs = {
        f"PA-{i:02d}": {
            "package": p,
            "ranges": [(plain_rels[p][0], plain_rels[p][20])],
            "severity": 90,
            "likelihood": 500,
            "exploited_day": None,
        }
        for i, p in enumerate(plain_pkgs)
    }
    plain_deps = [
        {
            "deployment_id": f"pd-{d:03d}",
            "criticality": (d % 5) + 1,
            "packages": {p: plain_rels[p][5] for p in plain_pkgs},
            "open": [{"advisory_id": f"PA-{i:02d}", "package": p, "fix_by": 20} for i, p in enumerate(plain_pkgs)],
        }
        for d in range(300)
    ]
    t1 = time.perf_counter()
    up_adv = choose_upgrades(15, 1000, plain_deps, plain_rels, plain_advs, plain_reqs)
    adv_ms = (time.perf_counter() - t1) * 1000.0
    print(
        f"Adversarial 10-req-per-release cyclic fleet (300x30 plain, 3000 rels, slots=1000): "
        f"{adv_ms:.2f} ms ({len(up_adv)} upgrades, {count_slots_v3(up_adv)} slots)"
    )
    assert_rules_v3(15, 1000, plain_deps, plain_rels, plain_advs, plain_reqs, up_adv, check_rule4_bruteforce=False)
    assert adv_ms < 700.0, f"too slow on adversarial cyclic fleet: {adv_ms:.2f} ms"


if __name__ == "__main__":
    test_spec_libz_api_worker_example()
    test_rule3_and_rule4_edge_cases()
    test_bruteforce_random_graphs()
    test_max_volume_with_dependencies()
    print("ALL STAGE-3 PHASE 1 PLANNER TESTS PASSED!")
