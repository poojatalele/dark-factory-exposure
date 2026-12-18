"""Dependency-aware planner (interface v3). Pure, no I/O.

  choose_upgrades(day, slots, deployments, releases, advisories, requires)
      -> [(deployment_id, (ecosystem, package), target key)]

Packages are (ecosystem, name) pairs, versions are comparable sort keys, and
`requires` maps (package, key) to [(required package, low or None, high or None)]
with low inclusive and high exclusive.

The policy is the stage-3 starting policy: walk the open exposures by weight and
add an upgrade to the oldest version that closes the exposure and that rule 3
allows; walk again while a walk adds something; when a walk adds nothing, take the
first exposure that a set of one deployment's upgrades would close and add the
smallest such set. A set is found by a complete search that is driven by
violated requirements, so the plan stops early only when no such set fits.
"""
from bisect import bisect_right, insort

from .versions import in_range, in_ranges

PkgKey = tuple          # (ecosystem, package)
Key = tuple             # version sort key
Req = tuple             # (required package, low or None, high or None)

MAX_SET_SIZE = 8          # largest set of one deployment's upgrades searched for
NODE_BUDGET = 10_000      # search steps for a whole plan; keeps a plan well under a second


def _weight(day, criticality, advisory, fix_by):
    exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
    return (criticality * advisory["severity"] * (10 if exploited else 1)
            * (5 if day > fix_by else 1))


class _Plan:
    def __init__(self, day, slots, deployments, releases, advisories, requires):
        self.slots = slots
        self.releases = releases
        self.advisories = advisories
        self.requires = requires
        self.nodes = 0
        self.used = 0
        self.shared = set()          # (package, key) of planned non-plain upgrades
        self.deps = {dep["deployment_id"]: dep for dep in deployments}
        self.assign = {dep_id: {} for dep_id in self.deps}     # planned upgrades
        self.final = {dep_id: dict(dep["packages"]) for dep_id, dep in self.deps.items()}
        self.rev = {}                # dep -> package -> {requirer: (low, high)} in `final`
        self.rev0 = {}               # dep -> package -> [(requirer, low, high)] as running
        for dep_id, dep in self.deps.items():
            self.rev[dep_id], self.rev0[dep_id] = {}, {}
            for package, key in dep["packages"].items():
                for target, low, high in requires.get((package, key), ()):
                    self.rev[dep_id].setdefault(target, {})[package] = (low, high)
                    self.rev0[dep_id].setdefault(target, []).append((package, low, high))
        self.epoch = {dep_id: 0 for dep_id in self.deps}
        self.ranked = self._rank(day)
        self.failed = {}             # (dep, advisory) -> stamp of a failed set search
        self.stalled = {}            # (dep, advisory) -> stamp of a walk that added nothing
        self.shared_count = {}       # package -> shared slots planned for it
        self.shared_keys = {}        # package -> sorted keys with a shared slot
        self.closing = {}            # advisory -> {key: True when the release is outside its ranges}

    def _rank(self, day):
        ranked = []
        for dep in self.deps.values():
            for exposure in dep["open"]:
                package = exposure["package"]
                if package in dep["packages"]:
                    advisory = self.advisories[exposure["advisory_id"]]
                    weight = _weight(day, dep["criticality"], advisory, exposure["fix_by"])
                    ranked.append((-weight, dep["deployment_id"], exposure["advisory_id"], package))
        ranked.sort(key=lambda item: item[:3])
        return ranked

    # slots

    def cost(self, package, key):
        return 0 if package[0] != "plain" and (package, key) in self.shared else 1

    # rule 3 for one more upgrade on top of what is planned

    def allows(self, dep_id, package, key):
        final = self.final[dep_id]
        for target, low, high in self.requires.get((package, key), ()):
            running = final.get(target)
            if running is None or not in_range(running, (low, high)):
                return False
        for low_high in self.rev[dep_id].get(package, {}).values():
            if not in_range(key, low_high):
                return False
        return True

    def commit(self, dep_id, upgrades):
        rev, final = self.rev[dep_id], self.final[dep_id]
        for package, key in upgrades.items():
            for target, _, _ in self.requires.get((package, final[package]), ()):
                rev.get(target, {}).pop(package, None)
        for package, key in upgrades.items():
            self.used += self.cost(package, key)
            if package[0] != "plain" and (package, key) not in self.shared:
                self.shared.add((package, key))
                self.shared_count[package] = self.shared_count.get(package, 0) + 1
                insort(self.shared_keys.setdefault(package, []), key)
            final[package] = key
            self.assign[dep_id][package] = key
            for target, low, high in self.requires.get((package, key), ()):
                rev.setdefault(target, {})[package] = (low, high)
        self.epoch[dep_id] += 1

    # the walk

    def newer(self, dep_id, package):
        versions = self.releases.get(package, ())
        return versions[bisect_right(versions, self.deps[dep_id]["packages"][package]):]

    def closing_versions(self, dep_id, adv_id, package):
        """Released versions newer than the one run that lie outside the advisory's ranges."""
        flags = self.closing.get(adv_id)
        if flags is None:
            ranges = self.advisories[adv_id]["ranges"]
            flags = {key: not in_ranges(key, ranges) for key in self.releases.get(package, ())}
            self.closing[adv_id] = flags
        if self.used >= self.slots:       # only releases that join a shared slot are affordable
            running = self.deps[dep_id]["packages"][package]
            return [key for key in self.shared_keys.get(package, ()) if key > running and flags[key]]
        return [key for key in self.newer(dep_id, package) if flags[key]]

    def walk(self):
        added = False
        for _, dep_id, adv_id, package in self.ranked:
            if package in self.assign[dep_id]:
                continue
            if self.used >= self.slots and package[0] == "plain":
                continue
            stamp = (self.epoch[dep_id], self.shared_count.get(package, 0))
            if self.stalled.get((dep_id, adv_id)) == stamp:
                continue
            for key in self.closing_versions(dep_id, adv_id, package):
                if self.used + self.cost(package, key) <= self.slots and self.allows(dep_id, package, key):
                    self.commit(dep_id, {package: key})
                    added = True
                    break
            else:
                self.stalled[(dep_id, adv_id)] = stamp
        return added

    # sets of upgrades

    def violation(self, dep_id, assign):
        """First broken requirement of `assign`: None, ("fail",), ("need", package, low, high)
        or ("move", package)."""
        running = self.deps[dep_id]["packages"]
        for package, key in assign.items():
            for target, low, high in self.requires.get((package, key), ()):
                other = assign.get(target, running.get(target))
                if other is None:
                    return ("fail",)
                if not in_range(other, (low, high)):
                    return ("fail",) if target in assign else ("need", target, low, high)
        for target, key in assign.items():
            for requirer, low, high in self.rev0[dep_id].get(target, ()):
                if requirer not in assign and not in_range(key, (low, high)):
                    return ("move", requirer)
        return None

    def search(self, dep_id, assign, added, cost, budget, remaining):
        """Smallest-first search for upgrades to add to `assign` until every requirement
        holds; returns the added upgrades or None."""
        self.nodes += 1
        if self.nodes > NODE_BUDGET:
            return None
        found = self.violation(dep_id, assign)
        if found is None:
            return added
        if found[0] == "fail" or budget == 0:
            return None
        package = found[1]
        running = self.deps[dep_id]["packages"][package]
        for key in self.releases.get(package, ())[bisect_right(self.releases.get(package, ()), running):]:
            if found[0] == "need" and not in_range(key, (found[2], found[3])):
                continue
            step = self.cost(package, key)
            if cost + step > remaining:
                continue
            result = self.search(dep_id, assign | {package: key}, added | {package: key},
                                 cost + step, budget - 1, remaining)
            if result is not None:
                return result
        return None

    def smallest_set(self, dep_id, adv_id, package):
        """The fewest upgrades that, with the deployment's plan so far, close the exposure
        and satisfy rule 3 within the remaining slots; None when there is none."""
        key = (dep_id, adv_id)
        stamp = (self.epoch[dep_id], len(self.shared))
        if self.failed.get(key) == stamp:
            return None
        remaining = self.slots - self.used
        found = self._smallest_set(dep_id, adv_id, package, remaining)
        if found is None:
            self.failed[key] = stamp
        return found

    def _smallest_set(self, dep_id, adv_id, package, remaining):
        targets = [(key, self.cost(package, key)) for key in self.closing_versions(dep_id, adv_id, package)]
        targets = [(key, step) for key, step in targets if step <= remaining]
        base = self.assign[dep_id]
        for budget in range(1, MAX_SET_SIZE + 1 if targets else 1):
            for key, step in targets:
                found = self.search(dep_id, base | {package: key}, {package: key}, step,
                                    budget - 1, remaining)
                if found is not None:
                    return found
            if self.nodes > NODE_BUDGET:
                break
        return None

    def add_one_set(self):
        for _, dep_id, adv_id, package in self.ranked:
            if package in self.assign[dep_id] or (self.used >= self.slots and package[0] == "plain"):
                continue
            found = self.smallest_set(dep_id, adv_id, package)
            if found is not None:
                self.commit(dep_id, found)
                return True
        return False

    def run(self):
        while self.slots > 0:
            if self.walk():
                continue
            if not self.add_one_set():
                break
        return sorted((dep_id, package, key) for dep_id, upgrades in self.assign.items()
                      for package, key in upgrades.items())


def choose_upgrades(day, slots, deployments, releases, advisories, requires):
    if slots <= 0 or not deployments:
        return []
    return _Plan(day, slots, deployments, releases, advisories, requires).run()
