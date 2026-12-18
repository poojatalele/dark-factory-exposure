"""The burst plan widens until its slots are filled or the fleet is exhausted."""
import os
import sys
import unittest
from dataclasses import replace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from exposure.burst import BurstPlanner
from exposure.planner import Advisory, Deployment, Snapshot

PACKAGE = ("plain", "libz")
DAY = 3


def fleet(vulnerable_from: int, size: int = 100) -> Snapshot:
    """`size` deployments, of which only those from `vulnerable_from` on are exposed."""
    old, new = (1, 0, 0), (2, 0, 0)
    deployments = [
        Deployment(f"d{n:03}", 3, frozenset([DAY]), {PACKAGE: old if n >= vulnerable_from else new},
                   {"A": 9} if n >= vulnerable_from else {})
        for n in range(size)]
    advisory = Advisory("A", PACKAGE, ((None, new),), 50, 1, 0, None)
    return Snapshot(deployments, {PACKAGE: [advisory]}, {PACKAGE: [old, new]})


def burst_plan(snapshot, day, slots):
    return BurstPlanner().quick_plan(snapshot, snapshot, day, slots)


class BurstPlanTest(unittest.TestCase):
    def test_reuses_a_plan_only_for_the_same_fleet_and_deployments(self):
        planner, snapshot = BurstPlanner(), fleet(0)
        first = planner.quick_plan(snapshot, snapshot, DAY, 36)
        self.assertIs(planner.quick_plan(snapshot, snapshot, DAY + 7, 36), first)
        self.assertEqual(planner.quick_plan(snapshot, snapshot, DAY + 1, 36), [])
        other = fleet(90)
        self.assertEqual(len(planner.quick_plan(other, other, DAY, 36)), 10)

    def test_a_full_plan_serves_the_burst_that_follows(self):
        planner, snapshot = BurstPlanner(), fleet(0)
        first = planner.full_plan(snapshot, snapshot, DAY, 36)
        self.assertIs(planner.quick_plan(snapshot, snapshot, DAY + 7, 36), first)

    def test_fills_the_slots(self):
        self.assertEqual(len(burst_plan(fleet(0), DAY, 36)), 36)

    def test_reaches_exposed_deployments_late_in_the_order(self):
        self.assertEqual(len(burst_plan(fleet(90), DAY, 36)), 10)

    def test_an_accepted_exposure_takes_no_slot(self):
        snapshot = fleet(0, size=2)
        first = replace(snapshot.deployments[0], accepted={"A": 9})
        found = burst_plan(replace(snapshot, deployments=[first, snapshot.deployments[1]]), DAY, 1)
        self.assertEqual([deployment for deployment, _, _ in found], ["d001"])

    def test_no_slots_and_no_window(self):
        self.assertEqual(burst_plan(fleet(0), DAY, 0), [])
        self.assertEqual(burst_plan(fleet(0), DAY + 1, 5), [])


if __name__ == "__main__":
    unittest.main()
