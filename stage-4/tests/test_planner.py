"""Unit tests for stage-3/exposure/planner.py invariants, Stage 3 dependency rules (136-139), and row 149 latency."""
import itertools
import os
import random
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from exposure.planner import Advisory, Deployment, Requirement, Snapshot, plan
from exposure.versions import ECOSYSTEMS, parse


def P(name: str, eco: str = "plain") -> tuple[str, str]:
    return (eco, name)


class PlannerInvariantTests(unittest.TestCase):
    def test_empty_and_zero_slots(self):
        pkg = P("libz")
        adv = Advisory("A1", pkg, (((1, 0, 0), (1, 2, 0)),), 80, 100, 0, None)
        dep = Deployment("d1", 5, frozenset({0, 1, 2, 3, 4, 5, 6}), {pkg: (1, 0, 0)}, {"A1": 30})
        snap = Snapshot([dep], {pkg: [adv]}, {pkg: [(1, 0, 0), (1, 2, 0)]})
        self.assertEqual(plan(snap, 0, 0), [])
        self.assertEqual(plan(Snapshot([], {}, {}), 0, 10), [])

    def test_respects_windows_frozen_and_newer_released_only(self):
        pz, pq = P("libz"), P("libq")
        adv = Advisory("A1", pz, (((1, 0, 0), (1, 2, 0)),), 80, 100, 0, None)
        d_win = Deployment("d1", 3, frozenset({1}), {pz: (1, 0, 0)}, {"A1": 30})
        d_nofix = Deployment("d2", 5, frozenset({0, 1, 2}), {pz: (1, 0, 0)}, {"A1": 30})
        d_frozen = Deployment("d4", 5, frozenset({0, 1, 2}), {pz: (1, 0, 0)}, {"A1": 30}, frozen=((0, 1),))
        adv_q = Advisory("A2", pq, (((1, 0, 0), (2, 0, 0)),), 95, 500, 0, None)
        d_q = Deployment("d3", 5, frozenset({0, 1, 2}), {pq: (1, 0, 0)}, {"A2": 7})
        snap = Snapshot(
            [d_win, d_nofix, d_frozen, d_q],
            {pz: [adv], pq: [adv_q]},
            {pz: [(1, 0, 0), (1, 2, 0)], pq: [(1, 0, 0)]},
        )
        self.assertEqual(plan(snap, 0, 5), [("d2", pz, (1, 2, 0))])
        self.assertEqual(
            set(plan(snap, 1, 5)),
            {("d1", pz, (1, 2, 0)), ("d2", pz, (1, 2, 0))},
        )
        self.assertEqual(
            set(plan(snap, 2, 5)),
            {("d2", pz, (1, 2, 0)), ("d4", pz, (1, 2, 0))},
        )

    def test_does_not_mutate_snapshot_and_is_deterministic(self):
        pkg = P("libz")
        adv = Advisory("A1", pkg, (((1, 0, 0), (1, 2, 0)),), 75, 100, 0, None)
        pkgs = {pkg: (1, 0, 0)}
        fix_by = {"A1": 30}
        dep = Deployment("d1", 3, frozenset({0}), pkgs, fix_by)
        rels = [(1, 0, 0), (1, 1, 0), (1, 2, 0)]
        snap = Snapshot([dep], {pkg: [adv]}, {pkg: rels})
        r1 = plan(snap, 0, 1)
        r2 = plan(snap, 0, 1)
        self.assertEqual(r1, r2)
        self.assertEqual(pkgs, {pkg: (1, 0, 0)})
        self.assertEqual(fix_by, {"A1": 30})
        self.assertEqual(rels, [(1, 0, 0), (1, 1, 0), (1, 2, 0)])

    def test_at_most_one_per_deployment_package(self):
        pkg = P("libz")
        a1 = Advisory("A1", pkg, (((1, 0, 0), (1, 1, 0)),), 90, 100, 0, None)
        a2 = Advisory("A2", pkg, (((1, 0, 0), (1, 2, 0)),), 80, 100, 0, None)
        dep = Deployment("d1", 4, frozenset({0}), {pkg: (1, 0, 0)}, {"A1": 7, "A2": 30})
        snap = Snapshot([dep], {pkg: [a1, a2]}, {pkg: [(1, 0, 0), (1, 1, 0), (1, 2, 0)]})
        got = plan(snap, 0, 5)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][0:2], ("d1", pkg))

    def test_multi_range_avoids_reopening(self):
        pkg = P("libz")
        adv = Advisory("A1", pkg, (((1, 0, 0), (1, 2, 0)), ((1, 4, 0), None)), 80, 100, 0, None)
        dep = Deployment("d1", 4, frozenset({0}), {pkg: (1, 0, 0)}, {"A1": 30})
        snap = Snapshot(
            [dep],
            {pkg: [adv]},
            {pkg: [(1, 0, 0), (1, 2, 0), (1, 3, 0), (1, 4, 0), (1, 5, 0)]},
        )
        got = plan(snap, 0, 1)
        self.assertEqual(len(got), 1)
        self.assertIn(got[0][2], {(1, 2, 0), (1, 3, 0)})

    def test_unfixed_plus_fixed_still_upgrades_to_close_fixed(self):
        pkg = P("libz")
        a_unfixed = Advisory("A1", pkg, (((1, 0, 0), None),), 95, 500, 0, None)
        a_fixed = Advisory("A2", pkg, (((1, 0, 0), (1, 2, 0)),), 70, 100, 0, None)
        dep = Deployment("d1", 5, frozenset({0}), {pkg: (1, 0, 0)}, {"A1": 7, "A2": 30})
        snap = Snapshot(
            [dep],
            {pkg: [a_unfixed, a_fixed]},
            {pkg: [(1, 0, 0), (1, 1, 0), (1, 2, 0)]},
        )
        got = plan(snap, 0, 1)
        self.assertEqual(got, [("d1", pkg, (1, 2, 0))])

    def test_shared_slots_across_non_plain_ecosystems_and_row98(self):
        heron_z = P("libz", "heron")
        plain_z = P("libz", "plain")
        v10, v20 = parse("heron", "1.0"), parse("heron", "2.0")
        p10, p20 = parse("plain", "1.0.0"), parse("plain", "2.0.0")
        ah = Advisory("AH", heron_z, ((v10, v20),), 80, 100, 0, None)
        ap = Advisory("AP", plain_z, ((p10, p20),), 90, 100, 0, None)
        d1 = Deployment("d1", 5, frozenset({0}), {heron_z: v10}, {"AH": 30})
        d2 = Deployment("d2", 1, frozenset({0}), {heron_z: v10}, {"AH": 30})
        d3 = Deployment("d3", 1, frozenset({0}), {heron_z: v10}, {"AH": 30})
        d4 = Deployment("d4", 3, frozenset({0}), {plain_z: p10}, {"AP": 30})
        snap = Snapshot(
            [d1, d2, d3, d4],
            {heron_z: [ah], plain_z: [ap]},
            {heron_z: [v10, v20], plain_z: [p10, p20]},
        )
        got = plan(snap, 0, 1)
        self.assertEqual(set(got), {("d1", heron_z, v20), ("d2", heron_z, v20), ("d3", heron_z, v20)})

    def test_free_shared_upgrade_coalesces_when_slots_full(self):
        wren_z = P("libz", "wren")
        v10 = parse("wren", "1.0.0")
        v20 = parse("wren", "2.0.0")
        v30 = parse("wren", "3.0.0")
        # d1 needs 2.0 (a1) & 3.0 (a2); d2 only needs 2.0 (a1), while a3 makes 3.0 unappealing
        # unless free or safe -> here 3.0 is safe for d2 too, just a_late only hurts 2.0 on d1
        a1 = Advisory("A1", wren_z, ((v10, v20),), 90, 100, 0, None)
        a2 = Advisory("A2", wren_z, ((v10, v30),), 80, 100, 0, None)
        # d3 also has a2 (but on 2.0, so chooses 3.0), while d2 only has a1 open at v10 -> chooses 2.0
        # wait: with slots=1, group (wren_z, 3.0) for d1+d3 wins, and d2 joins 3.0 for 0 extra slots!
        d1 = Deployment("d1", 5, frozenset({0}), {wren_z: v10}, {"A1": 7, "A2": 7})
        d3 = Deployment("d3", 5, frozenset({0}), {wren_z: v20}, {"A2": 7})
        d2 = Deployment("d2", 1, frozenset({0}), {wren_z: v10}, {"A1": 30})
        a_only_20 = Advisory("A3", wren_z, ((v20, v30),), 50, 100, 0, None)
        snap = Snapshot(
            [d1, d2, d3],
            {wren_z: [a1, a2, a_only_20]},
            {wren_z: [v10, v20, v30]},
        )
        got = dict(((d, p), v) for d, p, v in plan(snap, 0, 1))
        self.assertEqual(got[("d1", wren_z)], v30)
        self.assertEqual(got[("d3", wren_z)], v30)
        self.assertEqual(got[("d2", wren_z)], v30)

    def test_max_volume_stage2_cpu_under_300ms(self):
        pkgs = [P(f"lib{p:03d}", ECOSYSTEMS[p % 4]) for p in range(100)]
        releases = {
            pkg: [parse(pkg[0], f"1.0.{v}" if pkg[0] in ("plain", "wren") else f"1.{v}") for v in range(30)]
            for pkg in pkgs
        }
        advisories = {
            pkg: [
                Advisory(
                    f"ADV-{i:03d}-{k}",
                    pkg,
                    ((releases[pkg][0], releases[pkg][25]),),
                    75,
                    100,
                    0,
                    None,
                )
                for k in range(6)
            ]
            for i, pkg in enumerate(pkgs)
        }
        deployments = []
        for d in range(300):
            dep_pkgs = {pkgs[(d + p) % 100]: releases[pkgs[(d + p) % 100]][5] for p in range(30)}
            fix_by = {
                f"ADV-{(d + p) % 100:03d}-{k}": 30
                for p in range(30)
                for k in range(6)
            }
            deployments.append(Deployment(f"d{d:03d}", (d % 5) + 1, frozenset(range(7)), dep_pkgs, fix_by))
        snap = Snapshot(deployments, advisories, releases)
        t0 = time.process_time()
        got = plan(snap, 10, 36)
        dt = time.process_time() - t0
        self.assertGreaterEqual(len(got), 36)
        self.assertLess(dt, 0.3)

    def test_skewed_2900_releases_single_package_under_300ms(self):
        hot = P("lib000", "wren")
        releases = {hot: [parse("wren", f"1.0.{v}") for v in range(2900)]}
        for p in range(1, 100):
            pk = P(f"lib{p:03d}", ECOSYSTEMS[p % 4])
            releases[pk] = [parse(pk[0], "1.0.0" if pk[0] in ("plain", "wren") else "1.0")]
        advisories = {
            hot: [
                Advisory(
                    f"ADV-000-{k:03d}",
                    hot,
                    ((releases[hot][0], None if k % 5 == 0 else releases[hot][1500 + k * 2]),),
                    50 + (k % 50),
                    100,
                    0,
                    None,
                )
                for k in range(600)
            ]
        }
        advisories[hot].append(
            Advisory("ADV-LATE", hot, ((releases[hot][2890], None),), 90, 100, 0, None)
        )
        deployments = []
        for d in range(300):
            dep_pkgs = {hot: releases[hot][10]}
            for p in range(1, 30):
                pk = P(f"lib{p:03d}", ECOSYSTEMS[p % 4])
                dep_pkgs[pk] = releases[pk][0]
            fix_by = {f"ADV-000-{k:03d}": (5 if k < d else 30) for k in range(d, 600)}
            deployments.append(Deployment(f"d{d:03d}", 3, frozenset(range(7)), dep_pkgs, fix_by))
        snap = Snapshot(deployments, advisories, releases)
        t0 = time.process_time()
        got = plan(snap, 10, 100)
        dt = time.process_time() - t0
        self.assertGreaterEqual(len(got), 1)
        self.assertLess(dt, 0.3)


class Stage3DependencyPlannerTests(unittest.TestCase):
    def test_spec_example_coordinated_three_upgrade_bundle(self):
        libz, api, worker = P("libz"), P("api"), P("worker")
        v10, v11, v20 = (1, 0, 0), (1, 1, 0), (2, 0, 0)
        adv = Advisory("A1", libz, ((None, v11),), 90, 500, 0, None)
        dep = Deployment("d1", 5, frozenset({0}), {libz: v10, api: v10, worker: v10}, {"A1": 7})
        releases = {libz: [v10, v11, v20], api: [v10, v20], worker: [v10, v20]}
        requires = {
            api: {v10: (Requirement(libz, None, v11),), v20: (Requirement(libz, v11, None),)},
            worker: {v10: (Requirement(libz, None, v11),), v20: (Requirement(libz, v11, v20),)},
        }
        snap = Snapshot([dep], {libz: [adv]}, releases, requires)
        self.assertEqual(plan(snap, 0, 2), [])
        got = dict(((d, p), v) for d, p, v in plan(snap, 0, 3))
        self.assertEqual(got, {("d1", libz): v11, ("d1", api): v20, ("d1", worker): v20})

    def test_cycles_and_transitive_chain_repair(self):
        a, b, c = P("a", "wren"), P("b", "wren"), P("c", "wren")
        v1 = parse("wren", "1.0.0")
        v2 = parse("wren", "2.0.0")
        adv = Advisory("A1", c, ((v1, v2),), 80, 100, 0, None)
        dep = Deployment("d1", 5, frozenset({0}), {a: v1, b: v1, c: v1}, {"A1": 7})
        releases = {a: [v1, v2], b: [v1, v2], c: [v1, v2]}
        requires = {
            a: {v1: (Requirement(b, v1, v2),), v2: (Requirement(b, v2, None),)},
            b: {v1: (Requirement(c, v1, v2), Requirement(a, v1, v2)),
                v2: (Requirement(c, v2, None), Requirement(a, v2, None))},
        }
        snap = Snapshot([dep], {c: [adv]}, releases, requires)
        self.assertEqual(plan(snap, 0, 2), [])
        got = dict(((d, p), v) for d, p, v in plan(snap, 0, 3))
        self.assertEqual(got, {("d1", a): v2, ("d1", b): v2, ("d1", c): v2})

    def test_yanked_running_version_and_missing_dep_constraints(self):
        libz, app, missing = P("libz"), P("app"), P("missing")
        v10, v20, v30 = (1, 0, 0), (2, 0, 0), (3, 0, 0)
        adv = Advisory("A1", libz, ((None, v20),), 90, 100, 0, None)
        dep = Deployment("d1", 5, frozenset({0}), {libz: v10, app: v10}, {"A1": 7})
        # app 1.0.0 is yanked (omitted from releases) and requires libz < 2.0.0;
        # app 2.0.0 requires a package not running on d1; app 3.0.0 is clean.
        releases = {libz: [v10, v20], app: [v30]}
        requires = {
            app: {
                v10: (Requirement(libz, None, v20),),
                v20: (Requirement(missing, v10, None),),
                v30: (Requirement(libz, v20, None),),
            }
        }
        # Also release libz 3.0.0 that requires missing -> must never be selected.
        releases[libz].append(v30)
        requires[libz] = {v30: (Requirement(missing, v10, None),)}
        snap = Snapshot([dep], {libz: [adv]}, releases, requires)
        got = dict(((d, p), v) for d, p, v in plan(snap, 0, 2))
        self.assertEqual(got, {("d1", libz): v20, ("d1", app): v30})

    def test_shared_slot_bundle_coalesces_and_respects_rule3(self):
        api, libz, side = P("api", "wren"), P("libz", "wren"), P("side", "wren")
        v1, v2 = parse("wren", "1.0.0"), parse("wren", "2.0.0")
        adv = Advisory("A1", libz, ((v1, v2),), 80, 100, 0, None)
        d1 = Deployment("d1", 5, frozenset({0}), {api: v1, libz: v1}, {"A1": 7})
        d2 = Deployment("d2", 4, frozenset({0}), {api: v1, libz: v1}, {"A1": 7})
        # d3 runs side 1.0.0 which pins libz < 2.0.0 and side has no upgrade -> d3 cannot join!
        d3 = Deployment("d3", 5, frozenset({0}), {api: v1, libz: v1, side: v1}, {"A1": 7})
        releases = {api: [v1, v2], libz: [v1, v2], side: [v1]}
        requires = {
            api: {v1: (Requirement(libz, v1, v2),), v2: (Requirement(libz, v2, None),)},
            side: {v1: (Requirement(libz, v1, v2),)},
        }
        snap = Snapshot([d1, d2, d3], {libz: [adv]}, releases, requires)
        got = set(plan(snap, 0, 2))
        self.assertEqual(got, {("d1", api, v2), ("d1", libz, v2), ("d2", api, v2), ("d2", libz, v2)})

    def test_brute_force_rule3_and_rule4_oracle(self):
        def holds(ver, req: Requirement) -> bool:
            if ver is None:
                return False
            return (req.introduced is None or ver >= req.introduced) and (
                req.fixed is None or ver < req.fixed
            )

        def covered(ver, adv: Advisory) -> bool:
            return any((lo is None or ver >= lo) and (hi is None or ver < hi) for lo, hi in adv.ranges)

        def cost(ups) -> int:
            return sum(1 for _, p, _ in ups if p[0] == "plain") + len(
                {(p, v) for _, p, v in ups if p[0] != "plain"}
            )

        def dep_broken(snap: Snapshot, dep: Deployment, du: dict) -> bool:
            eff = dict(dep.packages)
            eff.update(du)
            moved = set(du)
            for p, v in eff.items():
                for req in snap.requires.get(p, {}).get(v, ()):
                    if (p in moved or req.package in moved) and not holds(eff.get(req.package), req):
                        return True
            return False

        rng = random.Random(999)
        for _ in range(100):
            eco = rng.choice(["plain", "wren", "heron"])
            pkgs = [P(f"p{i}", eco) for i in range(rng.randint(2, 4))]
            releases, requires, advisories, all_advs = {}, {}, {}, []
            for p in pkgs:
                vers = [parse(eco, f"{k}.0.0") for k in range(1, rng.randint(3, 5))]
                releases[p] = [v for v in vers if rng.random() > 0.15]
                for v in vers:
                    reqs = []
                    for q in pkgs:
                        if q != p and rng.random() < 0.45:
                            lo = rng.choice([None] + vers[:2])
                            hi = rng.choice([None] + vers[1:])
                            if lo is not None and hi is not None and lo >= hi:
                                hi = None
                            reqs.append(Requirement(q, lo, hi))
                    if reqs:
                        requires.setdefault(p, {})[v] = tuple(reqs)
                adv = Advisory(
                    f"A-{p[1]}", p, ((None, rng.choice([None, vers[1], vers[-1]])),),
                    rng.randint(20, 100), rng.randint(0, 1000), 0, 0 if rng.random() < 0.3 else None,
                )
                advisories[p] = [adv]
                all_advs.append(adv)
            deps = []
            for d_i in range(rng.randint(1, 3)):
                dp = {p: parse(eco, f"{rng.randint(1, 2)}.0.0") for p in pkgs if rng.random() < 0.85}
                fb = {a.advisory_id: rng.randint(0, 10) for a in all_advs if a.package in dp and covered(dp[a.package], a)}
                deps.append(Deployment(f"d{d_i}", rng.randint(1, 5), frozenset({2}), dp, fb))
            snap = Snapshot(deps, advisories, releases, requires)
            for slots in (0, 1, 2, 3, 5):
                ups = plan(snap, 2, slots)
                by_dep = {}
                for did, pkg, ver in ups:
                    self.assertNotIn(pkg, by_dep.get(did, {}))
                    by_dep.setdefault(did, {})[pkg] = ver
                self.assertLessEqual(cost(ups), slots)
                for dep in deps:
                    self.assertFalse(dep_broken(snap, dep, by_dep.get(dep.deployment_id, {})))
                if cost(ups) < slots:
                    for dep in deps:
                        du = by_dep.get(dep.deployment_id, {})
                        avail = [p for p in dep.packages if p not in du]
                        opts = [[None] + [v for v in releases[p] if v > dep.packages[p]] for p in avail]
                        for combo in itertools.product(*opts):
                            extra = {p: v for p, v in zip(avail, combo) if v is not None}
                            if not extra or cost(ups + [(dep.deployment_id, p, v) for p, v in extra.items()]) > slots:
                                continue
                            if not any(
                                a.package in extra and not covered(extra[a.package], a)
                                for aid in dep.fix_by for a in advisories.get(next(k for k in advisories if advisories[k][0].advisory_id == aid), [])
                            ):
                                continue
                            merged = dict(du)
                            merged.update(extra)
                            self.assertTrue(dep_broken(snap, dep, merged))

    def test_adversarial_30x35_dense_graph_under_300ms(self):
        eco = "wren"
        pkgs = [P(f"pkg{i:02d}", eco) for i in range(30)]
        releases, requires = {}, {}
        for i, p in enumerate(pkgs):
            vers = [parse(eco, f"{k}.0.0") for k in range(1, 36)]
            releases[p] = vers
            for r_idx, v in enumerate(vers):
                reqs = []
                for off in (1, 2, 3, 5, 7):
                    q = pkgs[(i + off) % 30]
                    if r_idx < 30:
                        reqs.append(Requirement(q, parse(eco, f"{(r_idx % 10) + 10}.0.0"), parse(eco, f"{(r_idx % 10) + 12}.0.0")))
                    else:
                        reqs.append(Requirement(q, parse(eco, "99.0.0" if i == 0 else "2.0.0"), None))
                requires.setdefault(p, {})[v] = tuple(reqs)
        advisories = {p: [Advisory(f"ADV-{i}", p, ((None, parse(eco, "35.0.0")),), 90, 900, 0, 0)] for i, p in enumerate(pkgs)}
        deps = [
            Deployment(f"d{d:03d}", 5, frozenset({0}), {p: parse(eco, "1.0.0") for p in pkgs}, {f"ADV-{i}": 5 for i in range(30)})
            for d in range(100)
        ]
        snap = Snapshot(deps, advisories, releases, requires)
        t0 = time.process_time()
        plan(snap, 0, 36)
        dt = time.process_time() - t0
        self.assertLess(dt, 0.3)

    def test_lockstep_chains_all_upgrades_under_300ms(self):
        eco = "plain"
        cases = [
            (6, 12, 8, 1),
            (8, 30, 12, 1),
            (10, 30, 20, 1),
            (6, 12, 600, 100),
            (4, 30, 1000, 300),
        ]
        for n_pkgs, n_vers, slots, n_deps in cases:
            pkgs = [P(f"p{i}", eco) for i in range(n_pkgs)]
            releases, requires = {}, {}
            for i, p in enumerate(pkgs):
                vers = [parse(eco, f"0.0.{k}") for k in range(n_vers)]
                releases[p] = vers
                if i > 0:
                    prev = pkgs[i - 1]
                    requires[p] = {
                        vers[k]: (Requirement(prev, vers[k], vers[k + 1] if k + 1 < n_vers else None),)
                        for k in range(n_vers)
                    }
            adv = Advisory("A0", pkgs[0], ((None, parse(eco, "0.0.1")),), 80, 500, 0, 0)
            advisories = {pkgs[0]: [adv]}
            deps = [
                Deployment(f"d{d}", 5, frozenset({0}), {p: parse(eco, "0.0.0") for p in pkgs}, {"A0": 5})
                for d in range(n_deps)
            ]
            snap = Snapshot(deps, advisories, releases, requires)
            t0 = time.process_time()
            ups = plan(snap, 0, slots)
            dt = time.process_time() - t0
            expected = min((slots // n_pkgs) * n_pkgs, n_pkgs * n_deps)
            self.assertEqual(len(ups), expected, f"case {(n_pkgs, n_vers, slots, n_deps)}")
            self.assertLess(dt, 0.3)
            by_dep = {}
            for did, pkg, ver in ups:
                by_dep.setdefault(did, {})[pkg] = ver
            for dep in deps:
                du = by_dep.get(dep.deployment_id, {})
                eff = {**dep.packages, **du}
                for p, v in eff.items():
                    for req in requires.get(p, {}).get(v, ()):
                        qv = eff[req.package]
                        self.assertTrue(
                            (req.introduced is None or qv >= req.introduced)
                            and (req.fixed is None or qv < req.fixed)
                        )


if __name__ == "__main__":
    unittest.main()
