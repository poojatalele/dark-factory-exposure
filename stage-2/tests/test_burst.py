"""The burst plan against a brute-force reading of rules 3 and 4."""
import os
import random
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from exposure.burst import quick_plan
from exposure.planner import Advisory, Deployment, Snapshot

DAY = 3


def inside(version, advisory):
    return any((low is None or version >= low) and (high is None or version < high)
               for low, high in advisory.ranges)


def random_snapshot(rng):
    versions = [(1, minor, 0) for minor in range(8)]
    releases = {p: sorted(rng.sample(versions, rng.randint(1, 8))) for p in ("a", "b")}
    advisories = {}
    for number in range(rng.randint(0, 6)):
        package = rng.choice("ab")
        ranges = []
        for _ in range(rng.randint(1, 3)):
            low, high = sorted(rng.sample(versions, 2))
            ranges.append((rng.choice([low, None]), rng.choice([high, None])))
        advisories.setdefault(package, []).append(
            Advisory(f"A{number}", package, tuple(ranges), 50, 1, 0, None))
    deployments = []
    for number in range(rng.randint(1, 4)):
        running = {p: rng.choice(releases[p]) for p in releases}
        fix_by = {a.advisory_id: 9 for p, found in advisories.items() for a in found
                  if inside(running[p], a)}
        deployments.append(Deployment(f"d{number}", rng.randint(1, 5),
                                      frozenset([rng.choice([DAY, DAY + 1])]), running, fix_by))
    return Snapshot(deployments, advisories, releases)


def closable(snapshot):
    """Every (deployment, package) where some allowed upgrade closes an exposure."""
    return {(d.deployment_id, package)
            for d in snapshot.deployments if DAY in d.windows
            for package, running in d.packages.items()
            for a in snapshot.advisories.get(package, ())
            if a.advisory_id in d.fix_by
            and any(v > running and not inside(v, a) for v in snapshot.releases[package])}


class BurstPlanTest(unittest.TestCase):
    def test_follows_the_plan_rules(self):
        rng = random.Random(1)
        for _ in range(3000):
            snapshot, slots = random_snapshot(rng), rng.randint(0, 6)
            upgrades = quick_plan(snapshot, DAY, slots)
            chosen = {(d, p) for d, p, _ in upgrades}
            expected = closable(snapshot)
            self.assertEqual(len(chosen), len(upgrades))
            self.assertLessEqual(chosen, expected)
            self.assertEqual(len(upgrades), min(slots, len(expected)))
            running = {d.deployment_id: d.packages for d in snapshot.deployments}
            for deployment_id, package, version in upgrades:
                self.assertIn(version, snapshot.releases[package])
                self.assertGreater(version, running[deployment_id][package])

    def test_fast_with_one_package_holding_most_releases(self):
        releases = [(1, n, 0) for n in range(2900)]
        advisories = [Advisory(f"A{n}", "a", ((None, None if n % 5 == 0 else (1, n, 0)),),
                               50, 1, 0, None) for n in range(600)]
        fix_by = {a.advisory_id: 9 for a in advisories}
        deployments = [Deployment(f"d{n}", 3, frozenset([DAY]), {"a": (1, 0, 0)}, fix_by)
                       for n in range(300)]
        snapshot = Snapshot(deployments, {"a": advisories}, {"a": releases})
        started = time.process_time()
        self.assertEqual(len(quick_plan(snapshot, DAY, 1000)), 300)
        self.assertLess(time.process_time() - started, 0.3)


if __name__ == "__main__":
    unittest.main()
