"""The fleet in memory, mirrored record by record into storage.

Changes go through methods that note the records they touched; `pending`
hands those records to storage. Stored responses are not kept in memory.
"""
import json
from bisect import bisect_left

from . import reach
from .history import BEFORE_ALL_DAYS, History
from .jsonutil import canonical
from .planner import Advisory, Deployment, Requirement, Snapshot
from .versions import parse

_EXPLOITED_FACTOR = 10
_OVERDUE_FACTOR = 5
_CACHED_PAST_VIEWS = 3000  # a past picture is some tens of kilobytes


def _fix_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    return 90 if severity >= 40 else 180


def package_id(ecosystem: str, name: str) -> str:
    """One string per package; these sort by ecosystem, then name."""
    return f"{ecosystem}/{name}"


def _package_of(advisory: dict) -> str:
    return package_id(advisory["ecosystem"], advisory["package"])


def _inside(version: str, advisory: dict) -> bool:
    ecosystem = advisory["ecosystem"]
    value = parse(ecosystem, version)
    return any(
        (r["introduced"] is None or value >= parse(ecosystem, r["introduced"]))
        and (r["fixed"] is None or value < parse(ecosystem, r["fixed"]))
        for r in advisory["ranges"])


def _bound(ecosystem: str, text):
    return None if text is None else parse(ecosystem, text)


def _exploited(advisory: dict, day: int) -> bool:
    return advisory["exploited_day"] is not None and advisory["exploited_day"] <= day


class State:
    def __init__(self, records=()):
        self.highest_day = 0
        self.floor = 0        # the earliest day that can be read
        self.history = History()
        self.teams = {}
        self.deployments = {}
        self.tokens = {}      # token -> {"caller", "current"}; old tokens stay
        self.releases = {}    # package id -> {as released: {"day", "yanked", "requires"}}
        self.advisories = {}  # advisory_id -> advisory document
        self.plans = {}       # str(day) -> upgrades
        tables = self._tables()
        for kind, key, doc in records:
            if kind == "highest_day":
                self.highest_day = json.loads(doc)
            elif kind == "floor":
                self.floor = json.loads(doc)
            elif kind in tables:
                tables[kind][key] = json.loads(doc)
        self.deployment_ids = sorted(self.deployments)
        self._by_package = {}
        for advisory in self.advisories.values():
            self._index_advisory(advisory)
        # package id -> {version key: version as released}
        self._released = {
            package: {parse(package.partition("/")[0], text): text for text in versions}
            for package, versions in self.releases.items()}
        self.history.index()
        self._views = {}      # deployment_id -> {key: derived view}
        self._past_views = 0
        self._dirty = set()
        self._summaries = {}  # as_of or None -> summary
        self._snapshot = None

    def _tables(self) -> dict:
        return {"team": self.teams, "deployment": self.deployments, "token": self.tokens,
                "release": self.releases, "advisory": self.advisories, "plan": self.plans,
                "past": self.history.entries}

    def records(self):
        """The whole state as records, for a reset."""
        yield "highest_day", "", canonical(self.highest_day)
        yield "floor", "", canonical(self.floor)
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
        # Changes are never dated before the highest day, so earlier days stay as they were.
        for day in [d for d in self._summaries if d is None or d >= self.highest_day]:
            del self._summaries[day]
        if kind == "deployment":
            self._views.pop(key, None)
        if kind in ("deployment", "release", "advisory"):
            self._snapshot = None

    # Changes

    def adopt(self) -> list:
        """Start the history of a fleet that has none, from the state it is in.

        Days before the highest accepted one were not recorded, so reading them
        is refused from now on. Returns the records that were added.
        """
        self.floor = self.highest_day
        records = [("floor", "", canonical(self.floor))]
        for deployment_id, deployment in self.deployments.items():
            if not self.history.knows(deployment_id):
                key = self.history.record(deployment_id, BEFORE_ALL_DAYS, deployment)
                records.append(("past", key, canonical(self.history.entries[key])))
        return records

    def accept_day(self, day: int) -> None:
        if day > self.highest_day:
            self.highest_day = day
            self._touch("highest_day", "")

    def add_release(self, package: str, version: str, day: int, requires: list) -> None:
        self.releases.setdefault(package, {})[version] = {
            "day": day, "yanked": None, "requires": requires}
        key = parse(package.partition("/")[0], version)
        self._released.setdefault(package, {})[key] = version
        self._touch("release", package)

    def yank(self, package: str, version: str, day: int) -> None:
        self.releases[package][version]["yanked"] = day
        self._touch("release", package)

    def released_as(self, package: str, version: str):
        """The text under which the same version was released, or None."""
        key = parse(package.partition("/")[0], version)
        return self._released.get(package, {}).get(key)

    def release_text(self, package: str, key) -> str:
        return self._released[package][key]

    def is_yanked(self, package: str, version: str) -> bool:
        return self.releases[package][version]["yanked"] is not None

    def add_advisory(self, advisory: dict) -> None:
        advisory_id, package = advisory["advisory_id"], _package_of(advisory)
        self.advisories[advisory_id] = advisory
        self._index_advisory(advisory)
        self._touch("advisory", advisory_id)
        for deployment_id, deployment in self.deployments.items():
            running = deployment["packages"].get(package)
            if running is not None and _inside(running, advisory):
                self._open(deployment, advisory, advisory["published_day"])
                self._touch("deployment", deployment_id)

    def _index_advisory(self, advisory: dict) -> None:
        found = self._by_package.setdefault(_package_of(advisory), {})
        found[advisory["advisory_id"]] = advisory

    def mark_exploited(self, advisory_id: str, day: int) -> None:
        self.advisories[advisory_id]["exploited_day"] = day
        self._touch("advisory", advisory_id)

    def scan(self, deployment_id: str, packages: dict, day: int) -> None:
        """`packages` maps package id to the version as the scan wrote it."""
        deployment = self.deployments[deployment_id]
        previous = deployment["exposures"]
        deployment.update(packages=packages, last_scan_day=day, exposures={})
        for package, version in packages.items():
            for advisory_id, advisory in self._by_package.get(package, {}).items():
                if not _inside(version, advisory):
                    continue
                if advisory_id in previous:
                    deployment["exposures"][advisory_id] = previous[advisory_id]
                else:
                    self._open(deployment, advisory, day)
        closed = [[advisory_id, exposure["opened_day"]]
                  for advisory_id, exposure in previous.items()
                  if advisory_id not in deployment["exposures"] and exposure["opened_day"] < day]
        self._remember(deployment_id, day, closed)

    def freeze(self, deployment_id: str, start: int, until: int) -> None:
        self.deployments[deployment_id]["freezes"].append([start, until])
        self._touch("deployment", deployment_id)

    def change(self, deployment_id: str, values: dict, day: int) -> None:
        self.deployments[deployment_id].update(values)
        self._remember(deployment_id, day)

    def _remember(self, deployment_id: str, day: int, closed=()) -> None:
        deployment = self.deployments[deployment_id]
        self._touch("past", self.history.record(deployment_id, day, deployment, closed))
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

    def _view(self, deployment_id: str, key: tuple, build):
        """A derived view of one deployment, kept until the deployment changes."""
        views = self._views.setdefault(deployment_id, {})
        if key not in views:
            if self._past_views >= _CACHED_PAST_VIEWS:
                self._views.clear()
                self._past_views = 0
                views = self._views.setdefault(deployment_id, {})
            self._past_views += key[1] is not None
            views[key] = build()
        return views[key]

    def _picture(self, deployment_id: str, as_of) -> dict:
        """The deployment now, or as it stood at the end of day `as_of`."""
        deployment = self.deployments[deployment_id]
        if as_of is None:
            return deployment

        def build():
            entry, opened = self.history.at(deployment_id, as_of, deployment["exposures"])
            exposures = {
                advisory_id: {"opened_day": since, "fix_by": since + _fix_days(
                    self.advisories[advisory_id]["severity"])}
                for advisory_id, since in opened.items()}
            return {**entry, "team_id": deployment["team_id"], "exposures": exposures}

        return self._view(deployment_id, ("picture", as_of), build)

    def deployment_view(self, deployment_id: str, as_of=None) -> dict:
        picture = self._picture(deployment_id, as_of)
        return {"deployment_id": deployment_id,
                "team_id": picture["team_id"],
                "criticality": picture["criticality"],
                "windows": picture["windows"],
                "packages": [self._named(package, version=version)
                             for package, version in sorted(picture["packages"].items())],
                "last_scan_day": picture["last_scan_day"]}

    @staticmethod
    def _named(package: str, **rest) -> dict:
        ecosystem, _, name = package.partition("/")
        return {"ecosystem": ecosystem, "package": name, **rest}

    def _exposed(self, deployment_id: str, as_of, ecosystem) -> list:
        """The deployment's advisory ids in order, of one ecosystem or of all."""
        return self._view(deployment_id, ("order", as_of, ecosystem), lambda: sorted(
            advisory_id for advisory_id in self._picture(deployment_id, as_of)["exposures"]
            if ecosystem in (None, self.advisories[advisory_id]["ecosystem"])))

    def _required(self, package: str, version: str) -> list:
        """The package ids the running release of `package` requires."""
        ecosystem = package.partition("/")[0]
        release = self.releases[package][self.released_as(package, version)]
        return [package_id(ecosystem, r["package"]) for r in release["requires"]]

    def _via(self, deployment_id: str, as_of) -> dict:
        return self._view(deployment_id, ("via", as_of), lambda: reach.via({
            package: self._required(package, version)
            for package, version in self._picture(deployment_id, as_of)["packages"].items()}))

    def exposures(self, team_id, deployment_id, ecosystem, after, limit: int, as_of=None):
        """Up to `limit` open exposures in order, and whether more follow."""
        if deployment_id is not None:
            ids = [deployment_id]
        else:
            ids = self.deployment_ids
        start = bisect_left(ids, after[0]) if after else 0
        found = []
        for current in ids[start:]:
            if team_id is not None and self.deployments[current]["team_id"] != team_id:
                continue
            for advisory_id in self._exposed(current, as_of, ecosystem):
                if after and (current, advisory_id) <= after:
                    continue
                if len(found) == limit:
                    return found, True
                found.append(self._exposure_view(current, advisory_id, as_of))
        return found, False

    def _exposure_view(self, deployment_id: str, advisory_id: str, as_of) -> dict:
        picture = self._picture(deployment_id, as_of)
        exposure = picture["exposures"][advisory_id]
        advisory = self.advisories[advisory_id]
        day = self.highest_day if as_of is None else as_of
        package = _package_of(advisory)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": advisory["ecosystem"], "package": advisory["package"],
                "version": picture["packages"][package],
                "via": self._via(deployment_id, as_of)[package],
                "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"],
                "exploited": _exploited(advisory, day),
                "overdue": day > exposure["fix_by"]}

    def summary(self, as_of=None) -> dict:
        if as_of not in self._summaries:
            self._summaries[as_of] = self._summarise(as_of)
        return self._summaries[as_of]

    def _open_on(self, deployment_id: str, as_of):
        """Criticality and (advisory_id, fix_by) of the exposures, now or at `as_of`.

        A summary needs no more, and building whole pictures for it is slow.
        """
        deployment = self.deployments[deployment_id]
        if as_of is None:
            return deployment["criticality"], (
                (advisory_id, exposure["fix_by"])
                for advisory_id, exposure in deployment["exposures"].items())
        entry, opened = self.history.at(deployment_id, as_of, deployment["exposures"])
        return entry["criticality"], (
            (advisory_id, since + _fix_days(self.advisories[advisory_id]["severity"]))
            for advisory_id, since in opened.items())

    def _summarise(self, as_of) -> dict:
        day = self.highest_day if as_of is None else as_of
        total = overdue = exploited = risk = 0
        for deployment_id in self.deployment_ids:
            criticality, open_then = self._open_on(deployment_id, as_of)
            for advisory_id, fix_by in open_then:
                advisory = self.advisories[advisory_id]
                weight = criticality * advisory["severity"]
                total += 1
                if _exploited(advisory, day):
                    exploited += 1
                    weight *= _EXPLOITED_FACTOR
                if day > fix_by:
                    overdue += 1
                    weight *= _OVERDUE_FACTOR
                risk += weight
        return {"day": day, "open_exposures": total, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    def snapshot(self) -> Snapshot:
        """What the planner sees; kept until the fleet or the feed changes."""
        if self._snapshot is None:
            self._snapshot = self._build_snapshot()
        return self._snapshot

    def _build_snapshot(self) -> Snapshot:
        keys = {package: tuple(package.split("/")) for package in
                {*self.releases, *self._by_package}}
        deployments = [
            Deployment(
                deployment_id=deployment_id,
                criticality=d["criticality"],
                windows=frozenset(d["windows"]),
                packages={keys[package]: parse(keys[package][0], version)
                          for package, version in d["packages"].items()},
                fix_by={advisory_id: e["fix_by"] for advisory_id, e in d["exposures"].items()},
                frozen=tuple(tuple(span) for span in d["freezes"]))
            for deployment_id, d in ((i, self.deployments[i]) for i in self.deployment_ids)]
        advisories = {
            keys[package]: [Advisory(
                advisory_id=a["advisory_id"], package=keys[package],
                ranges=tuple((_bound(a["ecosystem"], r["introduced"]),
                              _bound(a["ecosystem"], r["fixed"])) for r in a["ranges"]),
                severity=a["severity"], likelihood=a["likelihood"],
                published_day=a["published_day"], exploited_day=a["exploited_day"])
                for _, a in sorted(by_id.items())]
            for package, by_id in self._by_package.items()}
        releases = {
            keys[package]: sorted(key for key, text in released.items()
                                  if not self.is_yanked(package, text))
            for package, released in self._released.items()}
        requires = {}
        for package, released in self._released.items():
            ecosystem = keys[package][0]
            for key, text in released.items():
                found = self.releases[package][text]["requires"]
                if found:
                    requires.setdefault(keys[package], {})[key] = tuple(
                        Requirement((ecosystem, r["package"]),
                                    _bound(ecosystem, r["range"]["introduced"]),
                                    _bound(ecosystem, r["range"]["fixed"]))
                        for r in found)
        return Snapshot(deployments=deployments, advisories=advisories, releases=releases,
                        requires=requires)
