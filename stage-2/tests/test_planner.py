"""Unit tests for stage-2/exposure/planner.py invariants and Stage 2 rules (96-99)."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from exposure.planner import Advisory, Deployment, Snapshot, plan
from exposure.versions import parse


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
        # Day 2 is after freeze (0..1 inclusive), so d4 becomes eligible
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
        # heron libz -> 2.0 on d1, d2, d3 shares 1 slot even when a plain pkg has already taken slot 2?
        # With slots=1: d1 (crit 5) upgrades heron libz to 2.0 (1 slot), then d2 & d3 (crit 1) STILL
        # upgrade heron libz to 2.0 for 0 extra slots (row 98), while plain libz on d4 (1 slot) cannot fit.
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


if __name__ == "__main__":
    unittest.main()
