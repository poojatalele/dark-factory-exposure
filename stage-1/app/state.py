"""In-memory model of the service. The journal on disk is the source of truth;
this state is rebuilt from it by replaying every journal entry."""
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
                "packages": {}, "last_scan_day": None,
            }
        self.sorted_deployment_ids = sorted(self.deployments)
        self.releases = {}        # package -> ascending list of versions
        self.release_set = set()  # (package, version)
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

    def _grant(self, token, caller):
        self.tokens[token] = caller
        self.held.add(token)

    def rotate_token(self, caller, token):
        for old, holder in list(self.tokens.items()):
            if holder == caller:
                del self.tokens[old]
        self._grant(token, caller)

    # releases and advisories

    def add_release(self, package, version):
        bisect.insort(self.releases.setdefault(package, []), version)
        self.release_set.add((package, version))

    def add_advisory(self, record, ranges, day):
        adv_id = record["advisory_id"]
        self.advisories[adv_id] = record
        self.advisory_ranges[adv_id] = ranges
        self.advisories_by_package.setdefault(record["package"], []).append(adv_id)
        for dep_id in sorted(self.deployments_by_package.get(record["package"], ())):
            version = self.deployments[dep_id]["packages"][record["package"]]
            if in_ranges(version, ranges):
                self._open(dep_id, adv_id, version, day)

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
                version = packages.get(package)
                exposed = version is not None and in_ranges(version, self.advisory_ranges[adv_id])
                current = self.exposures.get(dep_id, {}).get(adv_id)
                if exposed and current is None:
                    self._open(dep_id, adv_id, version, day)
                elif exposed:
                    current["version"] = version
                elif current is not None:
                    del self.exposures[dep_id][adv_id]

    def _open(self, dep_id, adv_id, version, day):
        severity = self.advisories[adv_id]["severity"]
        self.exposures.setdefault(dep_id, {})[adv_id] = {
            "opened_day": day, "fix_by": day + fix_by_offset(severity), "version": version,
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
