"""In-memory model of the service. The journal on disk is the source of truth;
this state is rebuilt from it by replaying every journal entry.

A package is an (ecosystem, name) pair everywhere below; versions are sort keys
(see versions.py) and their text is kept beside them where it is shown."""
import bisect
from operator import itemgetter

from .versions import in_ranges

FIX_BY_OFFSETS = ((90, 7), (70, 30), (40, 90), (0, 180))


def fix_by_offset(severity):
    for threshold, offset in FIX_BY_OFFSETS:
        if severity >= threshold:
            return offset
    raise ValueError(severity)


class State:
    def __init__(self, config):
        self.config = config
        self.tokens = {}          # token -> caller id
        self.held = set()         # every token ever held by any caller
        self.team_ids = set()
        for team in config["teams"]:
            self._grant(team["token"], "team:" + team["team_id"])
            self.team_ids.add(team["team_id"])
        self._grant(config["feed_token"], "feed")
        self._grant(config["scanner_token"], "scanner")
        self._grant(config["ops_token"], "ops")
        self.deployments = {}
        for dep in config["deployments"]:
            self.deployments[dep["deployment_id"]] = {
                "deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
                "criticality": dep["criticality"], "windows": list(dep["windows"]),
                "packages": {}, "last_scan_day": None,   # package -> (key, text)
                "via_map": {},                            # package -> top-level package names
                "scans": [],                              # [(day, packages)] history
                "settings": [(-1, dep["criticality"], list(dep["windows"]))],  # [(day, crit, windows)]
            }
        self.sorted_deployment_ids = sorted(self.deployments)
        self.releases = {}        # package -> ascending list of version keys
        self.release_text = {}    # package -> {key: text as released}
        self.release_requires = {}  # (package, key) -> (parsed requirements, published list)
        self.yanked = set()       # (package, key)
        self.freezes = {}         # deployment_id -> [(from, until)]
        self.advisories = {}      # id -> public record
        self.advisory_ranges = {}  # id -> parsed ranges
        self.advisories_by_package = {}
        self.deployments_by_package = {}
        self.exposures = {}       # deployment_id -> {advisory_id: open exposure}
        self.history = {}         # deployment_id -> {advisory_id: [every exposure interval]}
        self.history_floor = 0    # as_of below this day is unknown (state came from an import)
        self.as_of_cache = (-1, {})
        self.plans = {}           # day -> plan
        self.idempotency = {}     # (caller, key) -> (path, canonical body, status, payload)
        self.highest_day = 0
        self.revision = 0
        self.summary_cache = None
        self.verify_recorded_plans = False

    def _grant(self, token, caller):
        self.tokens[token] = caller
        self.held.add(token)

    def rotate_token(self, caller, token):
        for old, holder in list(self.tokens.items()):
            if holder == caller:
                del self.tokens[old]
        self._grant(token, caller)

    # releases, yanks, freezes

    def add_release(self, package, key, text, requires):
        bisect.insort(self.releases.setdefault(package, []), key)
        self.release_text.setdefault(package, {})[key] = text
        self.release_requires[(package, key)] = requires

    def requirement_list(self, package, key):
        """Parsed requirements of one release: [(package, low, high)]."""
        return self.release_requires[(package, key)][0] if (package, key) in self.release_requires else []

    def compute_via(self, packages):
        """For each run package, the sorted names of the top-level packages that reach it."""
        edges, required = {}, set()
        for package, (key, _) in packages.items():
            edges[package] = [req[0] for req in self.requirement_list(package, key)
                              if req[0] in packages]
            required.update(edges[package])
        reached = {}
        for top in (package for package in packages if package not in required):
            seen, stack = {top}, [top]
            while stack:
                for nxt in edges[stack.pop()]:
                    if nxt not in seen:
                        seen.add(nxt)
                        stack.append(nxt)
            for package in seen:
                reached.setdefault(package, set()).add(top[1])
        return {package: sorted(names) for package, names in reached.items()}

    def active_releases(self):
        """Ascending keys of the releases that are not yanked, per package."""
        return {package: [key for key in keys if (package, key) not in self.yanked]
                for package, keys in self.releases.items()}

    def is_frozen(self, dep_id, day):
        return any(start <= day <= end for start, end in self.freezes.get(dep_id, ()))

    # advisories

    def advisory_package(self, adv_id):
        adv = self.advisories[adv_id]
        return (adv["ecosystem"], adv["package"])

    def add_advisory(self, record, ranges, day):
        adv_id = record["advisory_id"]
        package = (record["ecosystem"], record["package"])
        self.advisories[adv_id] = record
        self.advisory_ranges[adv_id] = ranges
        self.advisories_by_package.setdefault(package, []).append(adv_id)
        for dep_id in self.deployments_by_package.get(package, ()):
            key, text = self.deployments[dep_id]["packages"][package]
            if in_ranges(key, ranges):
                self._open(dep_id, adv_id, text, day)

    # scans

    def apply_scan(self, dep_id, packages, day):
        dep = self.deployments[dep_id]
        old = dep["packages"]
        dep["packages"] = packages
        dep["last_scan_day"] = day
        dep["scans"].append((day, packages))
        dep["via_map"] = self.compute_via(packages)
        for package in old:
            if package not in packages:
                self.deployments_by_package[package].discard(dep_id)
        for package in packages:
            self.deployments_by_package.setdefault(package, set()).add(dep_id)
        for package in set(old) | set(packages):
            for adv_id in self.advisories_by_package.get(package, ()):
                running = packages.get(package)
                exposed = running is not None and in_ranges(running[0], self.advisory_ranges[adv_id])
                current = self.exposures.get(dep_id, {}).get(adv_id)
                if exposed and current is None:
                    self._open(dep_id, adv_id, running[1], day)
                elif current is not None and not exposed:
                    current["closed_day"] = day
                    del self.exposures[dep_id][adv_id]
        for adv_id, exposure in self.exposures.get(dep_id, {}).items():
            package = self.advisory_package(adv_id)
            self._update(exposure, packages[package][1], dep["via_map"].get(package, []), day)

    @staticmethod
    def _update(exposure, text, via, day):
        """Record a new version text or via of a still-open exposure."""
        if text != exposure["version"]:
            exposure["version"] = text
            exposure["versions"].append((day, text))
        if via != exposure["via"]:
            exposure["via"] = via
            exposure["vias"].append((day, via))

    def _open(self, dep_id, adv_id, text, day):
        adv = self.advisories[adv_id]
        via = self.deployments[dep_id]["via_map"].get((adv["ecosystem"], adv["package"]), [])
        exposure = {"opened_day": day, "fix_by": day + fix_by_offset(adv["severity"]),
                    "version": text, "via": via, "closed_day": None,
                    "versions": [(day, text)], "vias": [(day, via)]}
        self.exposures.setdefault(dep_id, {})[adv_id] = exposure
        self.history.setdefault(dep_id, {}).setdefault(adv_id, []).append(exposure)

    # history

    @staticmethod
    def value_at(entries, day):
        """The latest (day, value...) entry made on or before `day`."""
        index = bisect.bisect_right(entries, day, key=itemgetter(0))
        return entries[index - 1] if index else None

    def open_at(self, dep_id, day):
        """Exposures of a deployment open at the end of `day`: {advisory_id: exposure}."""
        found = {}
        for adv_id, intervals in self.history.get(dep_id, {}).items():
            for exposure in intervals:
                closed = exposure["closed_day"]
                if exposure["opened_day"] <= day and (closed is None or closed > day):
                    found[adv_id] = exposure
        return found

    # risk

    def weight(self, adv_id, exposure, criticality, day):
        adv = self.advisories[adv_id]
        exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= day
        return (criticality * adv["severity"] * (10 if exploited else 1)
                * (5 if day > exposure["fix_by"] else 1))

    def criticality_at(self, dep_id, day):
        return self.value_at(self.deployments[dep_id]["settings"], day)[1]

    def summary(self, as_of=None):
        """The fleet summary; `as_of` None means the highest accepted day."""
        day = self.highest_day if as_of is None else as_of
        cache_revision, cache = self.as_of_cache
        if cache_revision != self.revision:
            cache = {}
            self.as_of_cache = (self.revision, cache)
        if day in cache:
            return cache[day]
        total = overdue = exploited_open = risk = 0
        for dep_id in self.sorted_deployment_ids:
            per_dep = self.exposures.get(dep_id, {}) if day == self.highest_day \
                else self.open_at(dep_id, day)
            criticality = self.criticality_at(dep_id, day)
            for adv_id, exposure in per_dep.items():
                adv = self.advisories[adv_id]
                total += 1
                overdue += day > exposure["fix_by"]
                exploited_open += adv["exploited_day"] is not None and adv["exploited_day"] <= day
                risk += self.weight(adv_id, exposure, criticality, day)
        cache[day] = {"day": day, "open_exposures": total, "overdue": overdue,
                      "exploited_open": exploited_open, "risk": risk}
        return cache[day]
