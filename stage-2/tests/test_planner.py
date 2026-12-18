"""Unit tests for stage-1/exposure/planner.py invariants and edge cases."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from exposure.planner import Advisory, Deployment, Snapshot, plan


class PlannerInvariantTests(unittest.TestCase):
    def test_empty_and_zero_slots(self):
        adv = Advisory("A1", "libz", (((1, 0, 0), (1, 2, 0)),), 80, 100, 0, None)
        dep = Deployment("d1", 5, frozenset({0, 1, 2, 3, 4, 5, 6}), {"libz": (1, 0, 0)}, {"A1": 30})
        snap = Snapshot([dep], {"libz": [adv]}, {"libz": [(1, 0, 0), (1, 2, 0)]})
        self.assertEqual(plan(snap, 0, 0), [])
        self.assertEqual(plan(Snapshot([], {}, {}), 0, 10), [])

    def test_respects_windows_and_newer_released_only(self):
        adv = Advisory("A1", "libz", (((1, 0, 0), (1, 2, 0)),), 80, 100, 0, None)
        d_win = Deployment("d1", 3, frozenset({1}), {"libz": (1, 0, 0)}, {"A1": 30})
        d_nofix = Deployment("d2", 5, frozenset({0, 1, 2}), {"libz": (1, 0, 0)}, {"A1": 30})
        # Only 1.0.0 released for libq -> no newer closing release
        adv_q = Advisory("A2", "libq", (((1, 0, 0), (2, 0, 0)),), 95, 500, 0, None)
        d_q = Deployment("d3", 5, frozenset({0, 1, 2}), {"libq": (1, 0, 0)}, {"A2": 7})
        snap = Snapshot(
            [d_win, d_nofix, d_q],
            {"libz": [adv], "libq": [adv_q]},
            {"libz": [(1, 0, 0), (1, 2, 0)], "libq": [(1, 0, 0)]},
        )
        # Day 0: d1 not in window (1), d3 has no closing release, only d2 eligible
        got = plan(snap, 0, 5)
        self.assertEqual(got, [("d2", "libz", (1, 2, 0))])
        # Day 1: d1 and d2 both eligible
        got_day1 = plan(snap, 1, 5)
        self.assertEqual(set(got_day1), {("d1", "libz", (1, 2, 0)), ("d2", "libz", (1, 2, 0))})

    def test_does_not_mutate_snapshot_and_is_deterministic(self):
        adv = Advisory("A1", "libz", (((1, 0, 0), (1, 2, 0)),), 75, 100, 0, None)
        pkgs = {"libz": (1, 0, 0)}
        fix_by = {"A1": 30}
        dep = Deployment("d1", 3, frozenset({0}), pkgs, fix_by)
        rels = [(1, 0, 0), (1, 1, 0), (1, 2, 0)]
        snap = Snapshot([dep], {"libz": [adv]}, {"libz": rels})
        r1 = plan(snap, 0, 1)
        r2 = plan(snap, 0, 1)
        self.assertEqual(r1, r2)
        self.assertEqual(pkgs, {"libz": (1, 0, 0)})
        self.assertEqual(fix_by, {"A1": 30})
        self.assertEqual(rels, [(1, 0, 0), (1, 1, 0), (1, 2, 0)])

    def test_at_most_one_per_deployment_package(self):
        a1 = Advisory("A1", "libz", (((1, 0, 0), (1, 1, 0)),), 90, 100, 0, None)
        a2 = Advisory("A2", "libz", (((1, 0, 0), (1, 2, 0)),), 80, 100, 0, None)
        dep = Deployment("d1", 4, frozenset({0}), {"libz": (1, 0, 0)}, {"A1": 7, "A2": 30})
        snap = Snapshot([dep], {"libz": [a1, a2]}, {"libz": [(1, 0, 0), (1, 1, 0), (1, 2, 0)]})
        got = plan(snap, 0, 5)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][0:2], ("d1", "libz"))

    def test_multi_range_avoids_reopening(self):
        adv = Advisory("A1", "libz", (((1, 0, 0), (1, 2, 0)), ((1, 4, 0), None)), 80, 100, 0, None)
        dep = Deployment("d1", 4, frozenset({0}), {"libz": (1, 0, 0)}, {"A1": 30})
        snap = Snapshot(
            [dep],
            {"libz": [adv]},
            {"libz": [(1, 0, 0), (1, 2, 0), (1, 3, 0), (1, 4, 0), (1, 5, 0)]},
        )
        got = plan(snap, 0, 1)
        self.assertEqual(len(got), 1)
        self.assertIn(got[0][2], {(1, 2, 0), (1, 3, 0)})

    def test_unfixed_plus_fixed_still_upgrades_to_close_fixed(self):
        a_unfixed = Advisory("A1", "libz", (((1, 0, 0), None),), 95, 500, 0, None)
        a_fixed = Advisory("A2", "libz", (((1, 0, 0), (1, 2, 0)),), 70, 100, 0, None)
        dep = Deployment("d1", 5, frozenset({0}), {"libz": (1, 0, 0)}, {"A1": 7, "A2": 30})
        snap = Snapshot(
            [dep],
            {"libz": [a_unfixed, a_fixed]},
            {"libz": [(1, 0, 0), (1, 1, 0), (1, 2, 0)]},
        )
        got = plan(snap, 0, 1)
        self.assertEqual(got, [("d1", "libz", (1, 2, 0))])

    def test_max_volume_cpu_under_300ms(self):
        import time

        releases = {
            f"lib{p:03d}": [(1, 0, v) for v in range(30)]
            for p in range(100)
        }
        advisories = {
            f"lib{p:03d}": [
                Advisory(
                    f"ADV-{p:03d}-{k}",
                    f"lib{p:03d}",
                    (((1, 0, 0), (1, 0, 25)),),
                    75,
                    100,
                    0,
                    None,
                )
                for k in range(6)
            ]
            for p in range(100)
        }
        deployments = []
        for d in range(300):
            pkgs = {f"lib{(d + p) % 100:03d}": (1, 0, 5) for p in range(30)}
            fix_by = {
                f"ADV-{(d + p) % 100:03d}-{k}": 30
                for p in range(30)
                for k in range(6)
            }
            deployments.append(Deployment(f"d{d:03d}", 3, frozenset(range(7)), pkgs, fix_by))
        snap = Snapshot(deployments, advisories, releases)
        t0 = time.process_time()
        got = plan(snap, 10, 100)
        dt = time.process_time() - t0
        self.assertEqual(len(got), 100)
        self.assertLess(dt, 0.3)

    def test_skewed_2900_releases_single_package_under_300ms(self):
        import time

        releases = {"lib000": [(1, 0, v) for v in range(2900)]}
        for p in range(1, 100):
            releases[f"lib{p:03d}"] = [(1, 0, 0)]
        advisories = {
            "lib000": [
                Advisory(
                    f"ADV-000-{k:03d}",
                    "lib000",
                    (((1, 0, 0), None if k % 5 == 0 else (1, 0, 1500 + k * 2)),),
                    50 + (k % 50),
                    100,
                    0,
                    None,
                )
                for k in range(600)
            ]
        }
        advisories["lib000"].append(
            Advisory("ADV-LATE", "lib000", (((1, 0, 2890), None),), 90, 100, 0, None)
        )
        deployments = []
        for d in range(300):
            pkgs = {"lib000": (1, 0, 10)}
            for p in range(1, 30):
                pkgs[f"lib{p:03d}"] = (1, 0, 0)
            fix_by = {f"ADV-000-{k:03d}": (5 if k < d else 30) for k in range(d, 600)}
            deployments.append(Deployment(f"d{d:03d}", 3, frozenset(range(7)), pkgs, fix_by))
        snap = Snapshot(deployments, advisories, releases)
        t0 = time.process_time()
        got = plan(snap, 10, 100)
        dt = time.process_time() - t0
        self.assertEqual(len(got), 100)
        self.assertLess(dt, 0.3)


if __name__ == "__main__":
    unittest.main()
