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
                "scans": [],                              # [[day, seq, packages]] in (day, seq) order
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
        self.known_floor = 0      # `known` below this day is unknown (state came from an import)
        self.scan_floor = 0       # scans dated below this day are stale (state came from an import)
        self.accepted_days = []   # day of every accepted request, by seq (its index)
        self.prefix_max = []      # running maximum of accepted_days
        self.adv_events = {}      # advisory -> [(day, seq, parsed ranges | None, severity)]
        self.flag_seq = {}        # advisory -> seq of the accepted flag
        self.acceptances = {}     # (deployment, advisory) -> [(from, until, seq)]
        self.late_scans = []      # [(seq, day, deployment)] scans accepted below the highest day
        self.cut_cache = (-1, {})
        self.read_cache = (-1, None)   # (revision, LRU of read answers)
        self.plans = {}           # day -> plan
        self.idempotency = {}     # (caller, key) -> (path, canonical body, status, payload)
        self.highest_day = 0
        self.revision = 0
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

    # time

    @property
    def seq(self):
        """The sequence number the request being applied gets if it is accepted."""
        return len(self.accepted_days)

    def record_accepted(self, day):
        self.accepted_days.append(day)
        self.prefix_max.append(max(day, self.prefix_max[-1] if self.prefix_max else day))

    def cut_for(self, known):
        """Index of the first accepted request dated after `known`; None when there is none
        (the prefix known on day `known` is the whole log)."""
        if known is None:
            return None
        index = bisect.bisect_right(self.prefix_max, known)
        return index if index < len(self.accepted_days) else None

    # advisories

    def advisory_package(self, adv_id):
        adv = self.advisories[adv_id]
        return (adv["ecosystem"], adv["package"])

    def add_advisory(self, record, ranges, day):
        adv_id = record["advisory_id"]
        package = (record["ecosystem"], record["package"])
        self.advisories[adv_id] = record
        self.advisory_ranges[adv_id] = ranges
        self.adv_events[adv_id] = [(day, self.seq, ranges, record["severity"])]
        self.advisories_by_package.setdefault(package, []).append(adv_id)
        self._evaluate_deployments(adv_id, day)

    def amend_advisory(self, adv_id, ranges, severity, day):
        """New parsed `ranges` and/or `severity` (None keeps the current value)."""
        record = self.advisories[adv_id]
        if ranges is not None:
            self.advisory_ranges[adv_id] = ranges
        if severity is not None:
            record["severity"] = severity
        record["amended_day"] = day
        self.adv_events[adv_id].append((day, self.seq, self.advisory_ranges[adv_id],
                                        record["severity"]))
        self._evaluate_deployments(adv_id, day)

    def withdraw_advisory(self, adv_id, day):
        record = self.advisories[adv_id]
        record["withdrawn_day"] = day
        self.advisory_ranges[adv_id] = None
        self.adv_events[adv_id].append((day, self.seq, None, record["severity"]))
        self._evaluate_deployments(adv_id, day)

    def _evaluate_deployments(self, adv_id, day):
        for dep_id in sorted(self.deployments_by_package.get(self.advisory_package(adv_id), ())):
            self._evaluate(dep_id, adv_id, day)

    def _evaluate(self, dep_id, adv_id, day):
        """Open or close the (deployment, advisory) exposure at the moment (day, seq) so that
        it holds exactly when rule 2 does for what the deployment runs now."""
        package = self.advisory_package(adv_id)
        running = self.deployments[dep_id]["packages"].get(package)
        ranges = self.advisory_ranges[adv_id]
        exposed = running is not None and ranges is not None and in_ranges(running[0], ranges)
        current = self.exposures.get(dep_id, {}).get(adv_id)
        if exposed and current is None:
            self._open(dep_id, adv_id, running[1], day)
        elif current is not None and not exposed:
            current["closed_day"], current["closed_seq"] = day, self.seq
            del self.exposures[dep_id][adv_id]

    def severity_at(self, adv_id, day):
        events = self.adv_events[adv_id]
        index = bisect.bisect_right(events, day, key=itemgetter(0))
        return events[max(index - 1, 0)][3]

    def fix_by(self, adv_id, exposure, day):
        return exposure["opened_day"] + fix_by_offset(self.severity_at(adv_id, day))

    # scans

    def apply_scan(self, dep_id, packages, day):
        """Record a scan. One dated on or after the highest day is the latest event, so the
        deployment moves on incrementally; an earlier one re-derives the whole timeline."""
        dep = self.deployments[dep_id]
        late = day < self.highest_day
        scans = dep["scans"]
        scans.insert(bisect.bisect_right(scans, day, key=itemgetter(0)), (day, self.seq, packages))
        if late:
            self.late_scans.append((self.seq, day, dep_id))
            self._install_derived(dep_id)
            return
        old = dep["packages"]
        dep["packages"] = packages
        dep["last_scan_day"] = day
        dep["via_map"] = self.compute_via(packages)
        self._reindex(dep_id, old, packages)
        for package in set(old) | set(packages):
            for adv_id in self.advisories_by_package.get(package, ()):
                self._evaluate(dep_id, adv_id, day)
        for adv_id, exposure in self.exposures.get(dep_id, {}).items():
            package = self.advisory_package(adv_id)
            self._update(exposure, packages[package][1], dep["via_map"].get(package, []),
                         day, self.seq)

    def _reindex(self, dep_id, old, packages):
        for package in old:
            if package not in packages:
                self.deployments_by_package[package].discard(dep_id)
        for package in packages:
            self.deployments_by_package.setdefault(package, set()).add(dep_id)

    @staticmethod
    def _update(exposure, text, via, day, seq):
        """Record a new version text or via of a still-open exposure."""
        if text != exposure["version"]:
            exposure["version"] = text
            exposure["versions"].append((day, seq, text))
        if via != exposure["via"]:
            exposure["via"] = via
            exposure["vias"].append((day, seq, via))

    def _open(self, dep_id, adv_id, text, day):
        via = self.deployments[dep_id]["via_map"].get(self.advisory_package(adv_id), [])
        exposure = self._new_exposure(day, self.seq, text, via)
        self.exposures.setdefault(dep_id, {})[adv_id] = exposure
        self.history.setdefault(dep_id, {}).setdefault(adv_id, []).append(exposure)

    @staticmethod
    def _new_exposure(day, seq, text, via):
        return {"opened_day": day, "opened_seq": seq, "closed_day": None, "closed_seq": None,
                "version": text, "via": via, "versions": [(day, seq, text)],
                "vias": [(day, seq, via)]}

    # re-deriving a deployment's timeline

    def _install_derived(self, dep_id):
        """Replace a deployment's timeline by one derived from all its scans."""
        dep = self.deployments[dep_id]
        old = dep["packages"]
        last = dep["scans"][-1]
        dep["packages"], dep["last_scan_day"] = last[2], last[0]
        dep["via_map"] = self.compute_via(last[2])
        self._reindex(dep_id, old, last[2])
        derived = self.derive(dep_id)
        self.history[dep_id] = derived
        self.exposures[dep_id] = {adv_id: intervals[-1] for adv_id, intervals in derived.items()
                                  if intervals[-1]["closed_day"] is None}

    def derive(self, dep_id, cut=None):
        """{advisory: [exposure intervals]} of a deployment, worked out from its scans and the
        advisories' events in (day, seq) order, using only requests with seq below `cut`."""
        scans = [scan for scan in self.deployments[dep_id]["scans"]
                 if cut is None or scan[1] < cut]
        vias = {}
        found = {}
        for package in {package for scan in scans for package in scan[2]}:
            for adv_id in self.advisories_by_package.get(package, ()):
                intervals = self._derive_pair(package, adv_id, scans, vias, cut)
                if intervals:
                    found[adv_id] = intervals
        return found

    def _derive_pair(self, package, adv_id, scans, vias, cut):
        events = [event for event in self.adv_events[adv_id] if cut is None or event[1] < cut]
        intervals, current, ranges = [], None, None
        if not events:
            return intervals
        moments = [(scan[0], scan[1]) for scan in scans]
        # start from the scan running when the advisory appeared
        i = bisect.bisect_left(moments, (events[0][0], events[0][1]))
        scan = scans[i - 1] if i else None
        j = 0
        while i < len(scans) or j < len(events):
            is_scan = j >= len(events) or (
                i < len(scans) and moments[i] < (events[j][0], events[j][1]))
            if is_scan:
                scan, i = scans[i], i + 1
                day, seq = scan[0], scan[1]
            else:
                ranges = events[j][2]
                day, seq = events[j][0], events[j][1]
                j += 1
            entry = scan[2].get(package) if scan else None
            if ranges is not None and entry is not None and in_ranges(entry[0], ranges):
                if scan[1] not in vias:
                    vias[scan[1]] = self.compute_via(scan[2])
                via = vias[scan[1]].get(package, [])
                if current is None:
                    current = self._new_exposure(day, seq, entry[1], via)
                    intervals.append(current)
                elif is_scan:
                    self._update(current, entry[1], via, day, seq)
            elif current is not None:
                current["closed_day"], current["closed_seq"] = day, seq
                current = None
        return intervals

    # history

    @staticmethod
    def value_at(entries, day):
        """The latest (day, ...) entry made on or before `day`."""
        index = bisect.bisect_right(entries, day, key=itemgetter(0))
        return entries[index - 1] if index else None

    def criticality_at(self, dep_id, day):
        return self.value_at(self.deployments[dep_id]["settings"], day)[1]

    def late_deployments(self, cut, day):
        """Deployments with a scan accepted from `cut` on that is dated by `day`: what was
        known before the cut differs from what is known now for them."""
        return {dep for seq, scan_day, dep in self.late_scans if seq >= cut and scan_day <= day}

    def known_history(self, dep_id, cut):
        """A deployment's exposure intervals as known from the requests below `cut`."""
        revision, cache = self.cut_cache
        if revision != self.revision:
            cache = {}
            self.cut_cache = (self.revision, cache)
        if (dep_id, cut) not in cache:
            cache[(dep_id, cut)] = self.derive(dep_id, cut)
        return cache[(dep_id, cut)]

    @staticmethod
    def open_in(history, day):
        """Exposures open at the end of `day`: {advisory_id: exposure}."""
        found = {}
        for adv_id, intervals in history.items():
            for exposure in intervals:
                closed = exposure["closed_day"]
                if exposure["opened_day"] <= day and (closed is None or closed > day):
                    found[adv_id] = exposure
        return found
