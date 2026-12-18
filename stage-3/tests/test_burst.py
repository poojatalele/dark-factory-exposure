"""The burst plan widens until its slots are filled or the fleet is exhausted."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from exposure.burst import burst_plan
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


class BurstPlanTest(unittest.TestCase):
    def test_fills_the_slots(self):
        self.assertEqual(len(burst_plan(fleet(0), DAY, 36)), 36)

    def test_reaches_exposed_deployments_late_in_the_order(self):
        self.assertEqual(len(burst_plan(fleet(90), DAY, 36)), 10)

    def test_no_slots_and_no_window(self):
        self.assertEqual(burst_plan(fleet(0), DAY, 0), [])
        self.assertEqual(burst_plan(fleet(0), DAY + 1, 5), [])


if __name__ == "__main__":
    unittest.main()
