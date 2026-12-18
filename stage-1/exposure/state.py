"""The fleet in memory, mirrored record by record into storage.

Changes go through methods that note the records they touched; `pending`
hands those records to storage. Stored responses are not kept in memory.
"""
import json
from bisect import bisect_left

from .jsonutil import canonical
from .planner import Advisory, Deployment, Snapshot
from .validation import version_tuple

_EXPLOITED_FACTOR = 10
_OVERDUE_FACTOR = 5


def _fix_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    return 90 if severity >= 40 else 180


def _inside(version: str, ranges: list) -> bool:
    value = version_tuple(version)
    return any(
        (r["introduced"] is None or value >= version_tuple(r["introduced"]))
        and (r["fixed"] is None or value < version_tuple(r["fixed"]))
        for r in ranges)


class State:
    def __init__(self, records=()):
        self.highest_day = 0
        self.teams = {}
        self.deployments = {}
        self.tokens = {}      # token -> {"caller", "current"}; old tokens stay
        self.releases = {}    # package -> {version: day}
        self.advisories = {}  # advisory_id -> advisory document
        self.plans = {}       # str(day) -> upgrades
        tables = self._tables()
        for kind, key, doc in records:
            if kind == "highest_day":
                self.highest_day = json.loads(doc)
            elif kind in tables:
                tables[kind][key] = json.loads(doc)
        self.deployment_ids = sorted(self.deployments)
        self._by_package = {}
        for advisory in self.advisories.values():
            self._by_package.setdefault(advisory["package"], {})[advisory["advisory_id"]] = advisory
        self._dirty = set()
        self._summary = None
        self._snapshot = None

    def _tables(self) -> dict:
        return {"team": self.teams, "deployment": self.deployments, "token": self.tokens,
                "release": self.releases, "advisory": self.advisories, "plan": self.plans}

    def records(self):
        """The whole state as records, for a reset."""
        yield "highest_day", "", canonical(self.highest_day)
        for kind, table in self._tables().items():
            for key, value in table.items():
                yield kind, key, canonical(value)

    def pending(self) -> list:
        """Records changed since the last call."""
        tables = self._tables()
        records = [(kind, key, canonical(self.highest_day if kind == "highest_day"
                                         else tables[kind][key]))
                   for kind, key in self._dirty]
        self._dirty.clear()
        return records

    def _touch(self, kind: str, key: str) -> None:
        self._dirty.add((kind, key))
        self._summary = None
        if kind in ("deployment", "release", "advisory"):
            self._snapshot = None

    # Changes

    def accept_day(self, day: int) -> None:
        if day > self.highest_day:
            self.highest_day = day
            self._touch("highest_day", "")

    def add_release(self, package: str, version: str, day: int) -> None:
        self.releases.setdefault(package, {})[version] = day
        self._touch("release", package)

    def add_advisory(self, advisory: dict) -> None:
        advisory_id, package = advisory["advisory_id"], advisory["package"]
        self.advisories[advisory_id] = advisory
        self._by_package.setdefault(package, {})[advisory_id] = advisory
        self._touch("advisory", advisory_id)
        for deployment_id, deployment in self.deployments.items():
            running = deployment["packages"].get(package)
            if running is not None and _inside(running, advisory["ranges"]):
                self._open(deployment, advisory, advisory["published_day"])
                self._touch("deployment", deployment_id)

    def mark_exploited(self, advisory_id: str, day: int) -> None:
        self.advisories[advisory_id]["exploited_day"] = day
        self._touch("advisory", advisory_id)

    def scan(self, deployment_id: str, packages: dict, day: int) -> None:
        deployment = self.deployments[deployment_id]
        previous = deployment["exposures"]
        deployment.update(packages=packages, last_scan_day=day, exposures={})
        for package, version in packages.items():
            for advisory_id, advisory in self._by_package.get(package, {}).items():
                if not _inside(version, advisory["ranges"]):
                    continue
                if advisory_id in previous:
                    deployment["exposures"][advisory_id] = previous[advisory_id]
                else:
                    self._open(deployment, advisory, day)
        self._touch("deployment", deployment_id)

    def change(self, deployment_id: str, values: dict) -> None:
        self.deployments[deployment_id].update(values)
        self._touch("deployment", deployment_id)

    def set_token(self, caller: str, secret: str) -> None:
        for held, record in self.tokens.items():
            if record["caller"] == caller and record["current"]:
                record["current"] = False
                self._touch("token", held)
        self.tokens[secret] = {"caller": caller, "current": True}
        self._touch("token", secret)

    def add_plan(self, day: int, upgrades: list) -> None:
        self.plans[str(day)] = upgrades
        self._touch("plan", str(day))

    @staticmethod
    def _open(deployment: dict, advisory: dict, day: int) -> None:
        deployment["exposures"][advisory["advisory_id"]] = {
            "opened_day": day, "fix_by": day + _fix_days(advisory["severity"])}

    # Views

    def caller_of(self, secret: str):
        record = self.tokens.get(secret)
        return record["caller"] if record and record["current"] else None

    def deployment_view(self, deployment_id: str) -> dict:
        deployment = self.deployments[deployment_id]
        return {"deployment_id": deployment_id,
                "team_id": deployment["team_id"],
                "criticality": deployment["criticality"],
                "windows": deployment["windows"],
                "packages": [{"package": name, "version": version}
                             for name, version in sorted(deployment["packages"].items())],
                "last_scan_day": deployment["last_scan_day"]}

    def exposures(self, team_id, deployment_id, after, limit: int):
        """Up to `limit` open exposures in order, and whether more follow."""
        if deployment_id is not None:
            ids = [deployment_id]
        else:
            ids = self.deployment_ids
        start = bisect_left(ids, after[0]) if after else 0
        found = []
        for current in ids[start:]:
            deployment = self.deployments[current]
            if team_id is not None and deployment["team_id"] != team_id:
                continue
            for advisory_id in sorted(deployment["exposures"]):
                if after and (current, advisory_id) <= after:
                    continue
                if len(found) == limit:
                    return found, True
                found.append(self._exposure_view(current, advisory_id))
        return found, False

    def _exposure_view(self, deployment_id: str, advisory_id: str) -> dict:
        deployment = self.deployments[deployment_id]
        exposure = deployment["exposures"][advisory_id]
        advisory = self.advisories[advisory_id]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "package": advisory["package"],
                "version": deployment["packages"][advisory["package"]],
                "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"],
                "exploited": advisory["exploited_day"] is not None,
                "overdue": self.highest_day > exposure["fix_by"]}

    def summary(self) -> dict:
        if self._summary is None:
            day = self.highest_day
            total = overdue = exploited = risk = 0
            for deployment in self.deployments.values():
                for advisory_id, exposure in deployment["exposures"].items():
                    advisory = self.advisories[advisory_id]
                    weight = deployment["criticality"] * advisory["severity"]
                    total += 1
                    if advisory["exploited_day"] is not None:
                        exploited += 1
                        if advisory["exploited_day"] <= day:
                            weight *= _EXPLOITED_FACTOR
                    if day > exposure["fix_by"]:
                        overdue += 1
                        weight *= _OVERDUE_FACTOR
                    risk += weight
            self._summary = {"day": day, "open_exposures": total, "overdue": overdue,
                             "exploited_open": exploited, "risk": risk}
        return self._summary

    def snapshot(self) -> Snapshot:
        """What the planner sees; kept until the fleet or the feed changes."""
        if self._snapshot is None:
            self._snapshot = self._build_snapshot()
        return self._snapshot

    def _build_snapshot(self) -> Snapshot:
        deployments = [
            Deployment(
                deployment_id=deployment_id,
                criticality=d["criticality"],
                windows=frozenset(d["windows"]),
                packages={name: version_tuple(v) for name, v in d["packages"].items()},
                fix_by={advisory_id: e["fix_by"] for advisory_id, e in d["exposures"].items()})
            for deployment_id, d in ((i, self.deployments[i]) for i in self.deployment_ids)]
        advisories = {
            package: [Advisory(
                advisory_id=a["advisory_id"], package=package,
                ranges=tuple(tuple(None if r[end] is None else version_tuple(r[end])
                                   for end in ("introduced", "fixed"))
                             for r in a["ranges"]),
                severity=a["severity"], likelihood=a["likelihood"],
                published_day=a["published_day"], exploited_day=a["exploited_day"])
                for _, a in sorted(by_id.items())]
            for package, by_id in self._by_package.items()}
        releases = {package: sorted(map(version_tuple, versions))
                    for package, versions in self.releases.items()}
        return Snapshot(deployments=deployments, advisories=advisories, releases=releases)
