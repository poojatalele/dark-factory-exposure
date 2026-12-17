"""In-memory model of the service. The journal on disk is the source of truth;
this state is rebuilt from it by replaying every journal entry.

A package is an (ecosystem, name) pair everywhere below; versions are sort keys
(see versions.py) and their text is kept beside them where it is shown."""
import bisect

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
            }
        self.sorted_deployment_ids = sorted(self.deployments)
        self.releases = {}        # package -> ascending list of version keys
        self.release_text = {}    # package -> {key: text as released}
        self.yanked = set()       # (package, key)
        self.freezes = {}         # deployment_id -> [(from, until)]
        self.advisories = {}      # id -> public record
        self.advisory_ranges = {}  # id -> parsed ranges
        self.advisories_by_package = {}
        self.deployments_by_package = {}
        self.exposures = {}       # deployment_id -> {advisory_id: exposure}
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

    def add_release(self, package, key, text):
        bisect.insort(self.releases.setdefault(package, []), key)
        self.release_text.setdefault(package, {})[key] = text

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
                elif exposed:
                    current["version"] = running[1]
                elif current is not None:
                    del self.exposures[dep_id][adv_id]

    def _open(self, dep_id, adv_id, text, day):
        severity = self.advisories[adv_id]["severity"]
        self.exposures.setdefault(dep_id, {})[adv_id] = {
            "opened_day": day, "fix_by": day + fix_by_offset(severity), "version": text,
        }

    # risk

    def weight(self, dep_id, adv_id, exposure, day):
        adv = self.advisories[adv_id]
        exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= day
        return (self.deployments[dep_id]["criticality"] * adv["severity"]
                * (10 if exploited else 1) * (5 if day > exposure["fix_by"] else 1))

    def summary(self):
        if self.summary_cache is not None and self.summary_cache[0] == self.revision:
            return self.summary_cache[1]
        day = self.highest_day
        total = overdue = exploited_open = risk = 0
        for dep_id, per_dep in self.exposures.items():
            for adv_id, exposure in per_dep.items():
                total += 1
                overdue += day > exposure["fix_by"]
                exploited_open += self.advisories[adv_id]["exploited_day"] is not None
                risk += self.weight(dep_id, adv_id, exposure, day)
        result = {"day": day, "open_exposures": total, "overdue": overdue,
                  "exploited_open": exploited_open, "risk": risk}
        self.summary_cache = (self.revision, result)
        return result
