"""Independent reference model for stage 4: replays the log of accepted requests. Nothing is kept
between reads, so every answer is worked out from the requests alone."""
import world_2 as w2
import world_4 as w4


class Model:
    def __init__(self, teams, deployments):
        self.deployments = {d: {"team_id": t, "criticality": c, "windows": w}
                            for d, t, c, w in deployments}
        self.log = []          # (day, seq, kind, data) in acceptance order

    def add(self, kind, data):
        self.log.append((data["day"], len(self.log), kind, data))

    @property
    def highest(self):
        return max((r[0] for r in self.log), default=0)

    def prefix(self, known):
        for i, r in enumerate(self.log):
            if known is not None and r[0] > known:
                return self.log[:i]
        return self.log

    def state(self, day=None, known=None):
        day = self.highest if day is None else day
        log = self.prefix(known)
        needs = {}
        for _, _, kind, d in log:
            if kind == "release":
                needs[(d["eco"], d["package"], w2.order(d["eco"], d["version"]))] = d["requires"]
        running, advisories, held = {}, {}, {}
        crit = {d: x["criticality"] for d, x in self.deployments.items()}
        windows = {d: x["windows"] for d, x in self.deployments.items()}
        last_scan, acceptances = {}, []
        by_package, mine = {}, {}      # package key -> advisories; deployment -> held advisories
        for when, _, kind, data in sorted(log, key=lambda r: r[:2]):
            if when > day:
                break
            pairs = []          # (deployment, advisory) this request can change
            if kind in ("advisory", "amend", "withdraw"):
                aid = data["advisory_id"]
                if kind == "advisory":
                    advisories[aid] = dict(data, gone=False, amended_day=None, withdrawn_day=None)
                    by_package.setdefault((data["eco"], data["package"]), []).append(aid)
                elif kind == "amend":
                    advisories[aid].update({k: data[k] for k in ("ranges", "severity") if k in data})
                    advisories[aid]["amended_day"] = when
                else:
                    advisories[aid].update(gone=True, withdrawn_day=when)
                pairs = [(d, aid) for d in running]
            elif kind == "scan":
                d = data["deployment_id"]
                running[d] = dict(data["running"])     # key (eco, package)
                last_scan[d] = when
                check = set(mine.get(d, ()))
                for key in running[d]:
                    check.update(by_package.get(key, ()))
                pairs = [(d, aid) for aid in check]
            elif kind == "change":
                if "criticality" in data:
                    crit[data["deployment_id"]] = data["criticality"]
                if "windows" in data:
                    windows[data["deployment_id"]] = data["windows"]
            elif kind == "accept":
                acceptances.append(data)
            for d, aid in pairs:
                a = advisories[aid]
                v = running[d].get((a["eco"], a["package"]))
                if v is not None and not a["gone"] and w4.inside(a["eco"], v, a["ranges"]):
                    held.setdefault((d, aid), when)
                    mine.setdefault(d, set()).add(aid)
                else:
                    held.pop((d, aid), None)
                    mine.get(d, set()).discard(aid)
        flags = {}   # "as known now": a later flag with an earlier `since` counts
        for _, _, kind, data in log:
            if kind == "flag":
                flags[data["advisory_id"]] = data.get("since", data["day"])
        return {"day": day, "running": running, "advisories": advisories, "held": held,
                "crit": crit, "windows": windows, "last_scan": last_scan, "flags": flags,
                "acceptances": acceptances, "needs": needs}

    def until(self, s, d, aid):
        return max((a["until"] for a in s["acceptances"] if a["deployment_id"] == d and
                    a["advisory_id"] == aid and a["day"] <= s["day"] <= a["until"]), default=None)

    def rows(self, s):
        rows, via = [], {}
        for (d, aid), opened in sorted(s["held"].items()):
            a, runs = s["advisories"][aid], s["running"][d]
            if d not in via:
                named = {f"{e}/{p}": v for (e, p), v in runs.items()}

                def needs(key, v):
                    eco, p = key.split("/")
                    return [(f"{eco}/{r['package']}", r["range"])
                            for r in s["needs"].get((eco, p, w2.order(eco, v)), [])]
                via[d] = w4.tops(named, needs)
            due = w4.fix_by(opened, a["severity"])
            until = self.until(s, d, aid)
            exploited = aid in s["flags"] and s["flags"][aid] <= s["day"]
            rows.append({"deployment_id": d, "advisory_id": aid, "ecosystem": a["eco"],
                         "package": a["package"], "version": runs[(a["eco"], a["package"])],
                         "opened_day": opened, "fix_by": due, "exploited": exploited,
                         "overdue": s["day"] > due and until is None,
                         "via": via[d][f"{a['eco']}/{a['package']}"], "accepted_until": until})
        return rows

    def summary(self, s):
        rows = self.rows(s)
        risk = sum(w4.weight(s["crit"][r["deployment_id"]],
                             s["advisories"][r["advisory_id"]]["severity"],
                             s["day"] if r["exploited"] else None, s["day"], r["fix_by"])
                   for r in rows if r["accepted_until"] is None)
        return {"day": s["day"], "open_exposures": len(rows),
                "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}

    def deployment(self, s, d):
        return {"deployment_id": d, "team_id": self.deployments[d]["team_id"],
                "criticality": s["crit"][d], "windows": s["windows"][d],
                "packages": sorted((e, p, v) for (e, p), v in s["running"].get(d, {}).items()),
                "last_scan_day": s["last_scan"].get(d)}
