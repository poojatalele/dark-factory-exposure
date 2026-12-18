"""The fleet in memory, mirrored record by record into storage.

Changes go through methods that note the records they touched; `pending`
hands those records to storage. Stored responses are not kept in memory.

Reads take `as_of` (None for now) and `known` (None for everything accepted).
"""
import json
import operator
from bisect import bisect_left
from itertools import compress

from . import planning, reach
from .advisories import RANGES, SEVERITY, covers, event_at
from .history import (ADVISORY, BEFORE_ALL_DAYS, END, OPENED, Timeline, runs)
from .jsonutil import canonical
from .packages import fix_days, package_id
from .versions import parse

_EXPLOITED_FACTOR = 10
_OVERDUE_FACTOR = 5
_LATE_SCAN_DAYS = 14
_CACHED_PAST_VIEWS = 3000  # a past picture is some tens of kilobytes
_COUNTERS = ("highest_day", "floor", "known_floor")


def _package_of(advisory: dict) -> str:
    return package_id(advisory["ecosystem"], advisory["package"])


class State:
    def __init__(self, records=()):
        self.highest_day = 0
        self.floor = 0        # the earliest day that can be read
        self.known_floor = 0  # the earliest day that late scans and `known` can name
        self.teams = {}
        self.deployments = {}
        self.tokens = {}      # token -> {"caller", "current"}; old tokens stay
        self.releases = {}    # package id -> {as released: {"day", "yanked", "requires"}}
        self.advisories = {}  # advisory_id -> the record as shown
        self.revisions = {}   # advisory_id -> {"flagged", "events"}, see advisories.py
        self.plans = {}       # str(day) -> upgrades
        self.acceptances = {}  # "deployment_id/advisory_id" -> [[from, until], ...]
        self.scans = {}       # "deployment_id/day/seq" -> scan
        self.profiles = {}    # "deployment_id/day" -> profile
        self.spans = {}       # "deployment_id/number" -> span, see history.py
        tables = self._tables()
        for kind, key, doc in records:
            if kind in _COUNTERS:
                setattr(self, kind, json.loads(doc))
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
        self._index_history()
        self._planned = {}    # (deployment_id, package id) -> [(plan day, version key)]
        for day, upgrades in self.plans.items():
            self._index_plan(int(day), upgrades)
        self._views = {}      # deployment_id -> {key: derived view}
        self._past_views = 0
        self._dirty = set()
        self._summaries = {}  # (as_of, known) -> summary
        self._snapshot = None

    def _index_history(self) -> None:
        self._timelines = {deployment_id: Timeline() for deployment_id in self.deployments}
        self._span_keys = {}  # id(span) -> key
        for scan_key, scan in self.scans.items():
            self._timelines[scan_key.partition("/")[0]].add_scan(scan)
        for key, profile in sorted(self.profiles.items(), key=lambda item: item[1]["day"]):
            self._timelines[key.partition("/")[0]].add_profile(profile)
        for key, span in self.spans.items():
            self._span_keys[id(span)] = key
            self._timelines[key.partition("/")[0]].add_span(span)
        numbers = [int(key.rpartition("/")[2]) for key in self.spans]
        self._next_span = max(numbers, default=0) + 1
        sequences = [scan["seq"] for scan in self.scans.values()]
        sequences += [event[1] for record in self.revisions.values() for event in record["events"]]
        self._sequence = max(sequences, default=0)

    def _tables(self) -> dict:
        return {"team": self.teams, "deployment": self.deployments, "token": self.tokens,
                "release": self.releases, "advisory": self.advisories,
                "revisions": self.revisions, "plan": self.plans,
                "acceptance": self.acceptances, "scan": self.scans, "profile": self.profiles,
                "span": self.spans}

    def records(self):
        """The whole state as records, for a reset."""
        for name in _COUNTERS:
            yield name, "", canonical(getattr(self, name))
        for kind, table in self._tables().items():
            for key, value in table.items():
                yield kind, key, canonical(value)

    def pending(self) -> list:
        """Records changed since the last call."""
        tables = self._tables()
        records = [(kind, key, canonical(getattr(self, kind) if kind in _COUNTERS
                                         else tables[kind][key]))
                   for kind, key in self._dirty]
        self._dirty.clear()
        return records

    def _touch(self, kind: str, key: str) -> None:
        self._dirty.add((kind, key))
        if kind == "deployment":
            self._views.pop(key, None)
        if kind in ("deployment", "release", "advisory"):
            self._snapshot = None

    def _forget_summaries(self, since: int) -> None:
        """Drop summaries that a change to the days from `since` on may alter.

        What was known before the highest day never changes.
        """
        stale = [(as_of, known) for as_of, known in self._summaries
                 if (as_of is None or as_of >= since)
                 and (known is None or known >= self.highest_day)]
        for key in stale:
            del self._summaries[key]

    # Setting up

    def seed(self, teams: dict, deployments: dict, tokens: dict) -> None:
        self.teams.update(teams)
        self.deployments.update(deployments)
        self.tokens.update({secret: {"caller": caller, "current": True}
                            for secret, caller in tokens.items()})
        self.deployment_ids = sorted(self.deployments)
        for deployment_id, deployment in self.deployments.items():
            self._timelines[deployment_id] = Timeline()
            self._remember_profile(deployment_id, deployment, BEFORE_ALL_DAYS)

    # Changes

    def accept_day(self, day: int) -> None:
        if day > self.highest_day:
            self.highest_day = day
            self._touch("highest_day", "")
            self._forget_summaries(day)  # days overdue depend on it

    def earliest_scan_day(self) -> int:
        return max(self.highest_day - _LATE_SCAN_DAYS, self.known_floor)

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
        advisory_id, day = advisory["advisory_id"], advisory["published_day"]
        self.advisories[advisory_id] = advisory
        self.revisions[advisory_id] = {"flagged": None, "events": []}
        self._index_advisory(advisory)
        self._revise(advisory_id, day, advisory["ranges"], advisory["severity"])

    def amend_advisory(self, advisory_id: str, values: dict, day: int) -> None:
        advisory = self.advisories[advisory_id]
        advisory.update(values, amended_day=day)
        self._revise(advisory_id, day, advisory["ranges"], advisory["severity"])

    def withdraw_advisory(self, advisory_id: str, day: int) -> None:
        self.advisories[advisory_id]["withdrawn_day"] = day
        self._revise(advisory_id, day, None, None)

    def _revise(self, advisory_id: str, day: int, ranges, severity) -> None:
        """Note what the advisory covers from now on and open or close exposures."""
        self._sequence += 1
        self.revisions[advisory_id]["events"].append([day, self._sequence, ranges, severity])
        self._touch("advisory", advisory_id)
        self._touch("revisions", advisory_id)
        self._views.clear()  # fix_by days depend on the severity
        self._forget_summaries(day)
        advisory = self.advisories[advisory_id]
        package, ecosystem = _package_of(advisory), advisory["ecosystem"]
        for deployment_id, deployment in self.deployments.items():
            holds = covers(ecosystem, deployment["packages"].get(package), ranges)
            self._hold(deployment_id, advisory_id, holds, day)

    def _index_advisory(self, advisory: dict) -> None:
        found = self._by_package.setdefault(_package_of(advisory), {})
        found[advisory["advisory_id"]] = advisory

    def mark_exploited(self, advisory_id: str, since: int, day: int) -> None:
        self.advisories[advisory_id]["exploited_day"] = since
        self.revisions[advisory_id]["flagged"] = day
        self._touch("advisory", advisory_id)
        self._touch("revisions", advisory_id)
        self._forget_summaries(since)

    def accept_risk(self, deployment_id: str, advisory_id: str, day: int, until: int) -> None:
        key = f"{deployment_id}/{advisory_id}"
        self.acceptances.setdefault(key, []).append([day, until])
        self._touch("acceptance", key)
        self._forget_summaries(day)

    def is_open(self, deployment_id: str, advisory_id: str) -> bool:
        return advisory_id in self._timelines[deployment_id].open

    def _hold(self, deployment_id: str, advisory_id: str, holds: bool, day: int) -> None:
        """Open or close an exposure as of the latest request."""
        timeline = self._timelines[deployment_id]
        if holds == (advisory_id in timeline.open):
            return
        if holds:
            self._add_span(deployment_id, [advisory_id, day, None, self._known_now(day), None])
        else:
            span = timeline.close(advisory_id, day)
            self._touch("span", self._span_keys[id(span)])
        self._touch("deployment", deployment_id)

    def _known_now(self, day: int) -> int:
        return max(self.highest_day, day)

    def _add_span(self, deployment_id: str, span: list) -> None:
        key = f"{deployment_id}/{self._next_span}"
        self._next_span += 1
        self.spans[key] = span
        self._span_keys[id(span)] = key
        self._timelines[deployment_id].add_span(span)
        self._touch("span", key)

    def scan(self, deployment_id: str, packages: dict, day: int) -> None:
        """`packages` maps package id to the version as the scan wrote it."""
        timeline = self._timelines[deployment_id]
        self._sequence += 1
        scan = {"day": day, "seq": self._sequence, "recorded": self._known_now(day),
                "packages": packages}
        key = f"{deployment_id}/{day}/{self._sequence}"
        self.scans[key] = scan
        timeline.add_scan(scan)
        self._touch("scan", key)
        self._touch("deployment", deployment_id)
        self._forget_summaries(day)
        before = timeline.scan_at(day, seq=self._sequence - 1)
        earlier = before["packages"] if before else {}
        late = day < self.highest_day
        for package in {*earlier, *packages}:
            if earlier.get(package) == packages.get(package):
                continue
            for advisory_id, advisory in self._by_package.get(package, {}).items():
                if late:
                    self._rewrite(deployment_id, advisory_id, package, scan)
                else:
                    holds = covers(advisory["ecosystem"], packages.get(package),
                                   self.revisions[advisory_id]["events"][-1][RANGES])
                    self._hold(deployment_id, advisory_id, holds, day)
        latest = timeline.scans[-1]
        self.deployments[deployment_id].update(
            packages=latest["packages"], last_scan_day=latest["day"])

    def _rewrite(self, deployment_id: str, advisory_id: str, package: str, late: dict) -> None:
        """Redo one exposure from a late scan on, keeping what was known before."""
        timeline = self._timelines[deployment_id]
        ecosystem = self.advisories[advisory_id]["ecosystem"]
        day, known = late["day"], self._known_now(late["day"])
        old = timeline.current_after(advisory_id, day)
        opened = next((span[OPENED] for span in old if span[OPENED] <= day), None)

        now = {"version": None, "ranges": None}
        events = self.revisions[advisory_id]["events"]
        in_force = event_at(events, day)
        now["ranges"] = in_force and in_force[RANGES]

        def change(name, value):
            return lambda: now.__setitem__(name, value)

        moments = [(scan["day"], scan["seq"], change("version", scan["packages"].get(package)))
                   for scan in [late, *timeline.scans_after(late)]]
        moments += [(event[0], event[1], change("ranges", event[RANGES]))
                    for event in events if event[0] > day]
        moments.sort(key=lambda item: item[:2])
        new = set(runs(moments, lambda: covers(ecosystem, now["version"], now["ranges"]), opened))

        for span in old:
            if (span[OPENED], span[END]) in new:
                new.remove((span[OPENED], span[END]))
            else:
                timeline.replace(span, known)
                self._touch("span", self._span_keys[id(span)])
        for start, end in sorted(new, key=lambda run: run[0]):
            self._add_span(deployment_id, [advisory_id, start, end, known, None])

    def freeze(self, deployment_id: str, start: int, until: int) -> None:
        self.deployments[deployment_id]["freezes"].append([start, until])
        self._touch("deployment", deployment_id)

    def change(self, deployment_id: str, values: dict, day: int) -> None:
        deployment = self.deployments[deployment_id]
        deployment.update(values)
        self._remember_profile(deployment_id, deployment, day)
        self._touch("deployment", deployment_id)
        self._forget_summaries(day)

    def _remember_profile(self, deployment_id: str, deployment: dict, day: int) -> None:
        key = f"{deployment_id}/{day}"
        profile = {"day": day, "criticality": deployment["criticality"],
                   "windows": deployment["windows"]}
        self.profiles[key] = profile
        self._timelines[deployment_id].add_profile(profile)
        self._touch("profile", key)

    def set_token(self, caller: str, secret: str) -> None:
        for held, record in self.tokens.items():
            if record["caller"] == caller and record["current"]:
                record["current"] = False
                self._touch("token", held)
        self.tokens[secret] = {"caller": caller, "current": True}
        self._touch("token", secret)

    def add_plan(self, day: int, upgrades: list) -> None:
        self.plans[str(day)] = upgrades
        self._index_plan(day, upgrades)
        self._touch("plan", str(day))

    def _index_plan(self, day: int, upgrades: list) -> None:
        for upgrade in upgrades:
            ecosystem = upgrade.get("ecosystem", "plain")
            package = package_id(ecosystem, upgrade["package"])
            self._planned.setdefault((upgrade["deployment_id"], package), []).append(
                (day, parse(ecosystem, upgrade["version"])))

    # Views

    def caller_of(self, secret: str):
        record = self.tokens.get(secret)
        return record["caller"] if record and record["current"] else None

    def _view(self, deployment_id: str, key: tuple, build):
        """A derived view of one deployment, kept until the deployment changes.

        `key` is (name, as_of, known, ...).
        """
        views = self._views.setdefault(deployment_id, {})
        if key not in views:
            if self._past_views >= _CACHED_PAST_VIEWS:
                self._views.clear()
                self._past_views = 0
                views = self._views.setdefault(deployment_id, {})
            self._past_views += key[1] is not None
            views[key] = build()
        return views[key]

    def _picture(self, deployment_id: str, as_of, known) -> dict:
        """What the deployment ran and its open exposures {advisory_id: opened_day}."""
        def build():
            timeline = self._timelines[deployment_id]
            if as_of is None:
                deployment = self.deployments[deployment_id]
                return {**deployment, "exposures": self.open_exposures(deployment_id)}
            scan = timeline.scan_at(as_of, known)
            profile = timeline.profile_at(as_of)
            return {"team_id": self.deployments[deployment_id]["team_id"],
                    "criticality": profile["criticality"], "windows": profile["windows"],
                    "packages": scan["packages"] if scan else {},
                    "last_scan_day": scan["day"] if scan else None,
                    "exposures": timeline.open_at(as_of, known)}

        return self._view(deployment_id, ("picture", as_of, known), build)

    def deployment_view(self, deployment_id: str, as_of=None) -> dict:
        picture = self._picture(deployment_id, as_of, None)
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

    def _exposed(self, deployment_id: str, as_of, known, ecosystem) -> list:
        """The deployment's advisory ids in order, of one ecosystem or of all."""
        return self._view(deployment_id, ("order", as_of, known, ecosystem), lambda: sorted(
            advisory_id
            for advisory_id in self._picture(deployment_id, as_of, known)["exposures"]
            if ecosystem in (None, self.advisories[advisory_id]["ecosystem"])))

    def _required(self, package: str, version: str) -> list:
        """The package ids the running release of `package` requires."""
        ecosystem = package.partition("/")[0]
        release = self.releases[package][self.released_as(package, version)]
        return [package_id(ecosystem, r["package"]) for r in release["requires"]]

    def _via(self, deployment_id: str, as_of, known) -> dict:
        packages = self._picture(deployment_id, as_of, known)["packages"]
        return self._view(deployment_id, ("via", as_of, known), lambda: reach.via({
            package: self._required(package, version)
            for package, version in packages.items()}))

    def exposures(self, team_id, deployment_id, ecosystem, after, limit: int,
                  as_of=None, known=None):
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
            for advisory_id in self._exposed(current, as_of, known, ecosystem):
                if after and (current, advisory_id) <= after:
                    continue
                if len(found) == limit:
                    return found, True
                found.append(self._exposure_view(current, advisory_id, as_of, known))
        return found, False

    def _severity(self, advisory_id: str, as_of) -> int:
        if as_of is None:
            return self.advisories[advisory_id]["severity"]
        return event_at(self.revisions[advisory_id]["events"], as_of)[SEVERITY]

    def _exploited(self, advisory_id: str, day: int, known) -> bool:
        since = self.advisories[advisory_id]["exploited_day"]
        return (since is not None and since <= day
                and (known is None or self.revisions[advisory_id]["flagged"] <= known))

    def _exposure_view(self, deployment_id: str, advisory_id: str, as_of, known) -> dict:
        picture = self._picture(deployment_id, as_of, known)
        advisory = self.advisories[advisory_id]
        day = self.highest_day if as_of is None else as_of
        package = _package_of(advisory)
        opened = picture["exposures"][advisory_id]
        fix_by = opened + fix_days(self._severity(advisory_id, as_of))
        accepted_until = self.accepted_until(deployment_id, advisory_id, day)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": advisory["ecosystem"], "package": advisory["package"],
                "version": picture["packages"][package],
                "via": self._via(deployment_id, as_of, known)[package],
                "opened_day": opened, "fix_by": fix_by,
                "exploited": self._exploited(advisory_id, day, known),
                "overdue": accepted_until is None and day > fix_by,
                "accepted_until": accepted_until}

    def summary(self, as_of=None, known=None) -> dict:
        if (as_of, known) not in self._summaries:
            self._summaries[as_of, known] = self._summarise(as_of, known)
        return self._summaries[as_of, known]

    def _open_on(self, deployment_id: str, as_of, known):
        """Criticality and {advisory_id: opened_day} of the exposures then.

        A summary needs no more, and building whole pictures for it is slow.
        """
        if as_of is None:
            return (self.deployments[deployment_id]["criticality"],
                    self.open_exposures(deployment_id))
        timeline = self._timelines[deployment_id]
        return timeline.profile_at(as_of)["criticality"], timeline.open_at(as_of, known)

    def _summarise(self, as_of, known) -> dict:
        """Counts and risk over every open exposure.

        There can be hundreds of thousands, so each deployment is added up with
        `map` over tables of what each advisory contributes.
        """
        day = self.highest_day if as_of is None else as_of
        weight, overdue_before, is_exploited = {}, {}, {}
        for advisory_id, revisions in self.revisions.items():
            event = event_at(revisions["events"], day)
            if event is None or event[RANGES] is None:
                continue  # not published or withdrawn by then: it exposes nothing
            flag = self._exploited(advisory_id, day, known)
            is_exploited[advisory_id] = flag
            weight[advisory_id] = event[SEVERITY] * (_EXPLOITED_FACTOR if flag else 1)
            overdue_before[advisory_id] = day - fix_days(event[SEVERITY])  # opened earlier
        total = overdue = exploited = risk = 0
        for deployment_id in self.deployment_ids:
            criticality, opened = self._open_on(deployment_id, as_of, known)
            late = list(map(operator.lt, opened.values(),
                            map(overdue_before.__getitem__, opened)))
            weights = list(map(weight.__getitem__, opened))
            total += len(opened)
            overdue += sum(late)
            exploited += sum(map(is_exploited.__getitem__, opened))
            risk += criticality * (
                sum(weights) + (_OVERDUE_FACTOR - 1) * sum(compress(weights, late)))
        # Few exposures are accepted: take those back out.
        for key in self.acceptances:
            deployment_id, _, advisory_id = key.partition("/")
            if self.accepted_until(deployment_id, advisory_id, day) is None:
                continue
            criticality, opened = self._open_on(deployment_id, as_of, known)
            if advisory_id in opened:
                late = opened[advisory_id] < overdue_before[advisory_id]
                overdue -= late
                risk -= criticality * weight[advisory_id] * (_OVERDUE_FACTOR if late else 1)
        return {"day": day, "open_exposures": total, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    # What the planner sees

    def snapshot(self, day: int):
        """(fleet, the fleet as planned on `day`).

        The first is kept until the fleet or the feed changes; the second adds
        what is accepted on the day and what earlier plans did not achieve.
        """
        if self._snapshot is None:
            self._snapshot = planning.fleet(self)
        return self._snapshot, planning.on_day(self, self._snapshot, day)

    def open_exposures(self, deployment_id: str) -> dict:
        """{advisory_id: opened_day} of what holds now; not to be changed."""
        return self._timelines[deployment_id].open_days

    def accepted_until(self, deployment_id: str, advisory_id: str, day: int):
        spans = self.acceptances.get(f"{deployment_id}/{advisory_id}", ())
        return max((until for start, until in spans if start <= day <= until), default=None)

    def advisories_by_package(self) -> dict:
        return self._by_package

    def releases_by_package(self) -> dict:
        """package id -> {version key: version as released}"""
        return self._released

    def planned_upgrades(self) -> dict:
        """(deployment_id, package id) -> [(plan day, version key)]"""
        return self._planned
