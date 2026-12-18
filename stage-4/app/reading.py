"""Read side: the exposures and summary of one read day, as known on some day.

`as_of` is the read day D (None: the highest accepted day). `known` limits the requests
used to those accepted before the first one dated after `known` (None: all of them)."""


class Reader:
    def __init__(self, state, as_of=None, known=None):
        self.state = state
        self.live = as_of is None
        self.day = state.highest_day if self.live else as_of
        self.cut = None if self.live else state.cut_for(known)
        self.late = set() if self.cut is None else state.late_deployments(self.cut, self.day)

    def open(self, dep_id):
        """{advisory_id: exposure interval} open at the end of the read day."""
        state = self.state
        if self.live:
            return state.exposures.get(dep_id, {})
        history = (state.known_history(dep_id, self.cut) if dep_id in self.late
                   else state.history.get(dep_id, {}))
        return state.open_in(history, self.day)

    def exploited(self, adv_id):
        adv = self.state.advisories[adv_id]
        since = adv["exploited_day"]
        return (since is not None and since <= self.day
                and (self.cut is None or self.state.flag_seq[adv_id] < self.cut))

    def accepted_until(self, dep_id, adv_id):
        """Highest `until` of the acceptances covering the read day, else None."""
        covering = [until for start, until, seq in self.state.acceptances.get((dep_id, adv_id), ())
                    if start <= self.day <= until and (self.cut is None or seq < self.cut)]
        return max(covering) if covering else None

    def version_and_via(self, exposure):
        if self.live:
            return exposure["version"], exposure["via"]
        state = self.state
        return (state.value_at(exposure["versions"], self.day)[2],
                state.value_at(exposure["vias"], self.day)[2])

    def view(self, dep_id, adv_id, exposure):
        state = self.state
        adv = state.advisories[adv_id]
        version, via = self.version_and_via(exposure)
        fix_by = state.fix_by(adv_id, exposure, self.day)
        accepted = self.accepted_until(dep_id, adv_id)
        return {"deployment_id": dep_id, "advisory_id": adv_id, "ecosystem": adv["ecosystem"],
                "package": adv["package"], "version": version, "via": via,
                "opened_day": exposure["opened_day"], "fix_by": fix_by,
                "exploited": self.exploited(adv_id),
                "overdue": accepted is None and self.day > fix_by,
                "accepted_until": accepted}

    def summary(self):
        state = self.state
        total = overdue = exploited_open = risk = 0
        for dep_id in state.sorted_deployment_ids:
            criticality = state.criticality_at(dep_id, self.day)
            for adv_id, exposure in self.open(dep_id).items():
                view = self.view(dep_id, adv_id, exposure)
                severity = state.severity_at(adv_id, self.day)
                total += 1
                overdue += view["overdue"]
                exploited_open += view["exploited"]
                if view["accepted_until"] is None:
                    risk += (criticality * severity * (10 if view["exploited"] else 1)
                             * (5 if view["overdue"] else 1))
        return {"day": self.day, "open_exposures": total, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}
