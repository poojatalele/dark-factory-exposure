"""Row 100: quarter loss of the service against a reference model of the stage-2 starting policy.
usage: BASE_URL=... <venv python> baseline2.py SEED..."""
import os
import sys

import baseline as b1
import world_2 as w2


class Reference(b1.Reference):
    def reset(self, body):
        super().reset(body)
        self.releases, self.yanked, self.freezes = {}, {}, {}

    def settle(self, dep_ids):
        for d in dep_ids:
            running = self.deps[d]["running"]
            holding = {a for a, x in self.adv.items() if x["key"] in running
                       and w2.inside(x["key"].split("/")[0], running[x["key"]], x["ranges"])}
            for key in [k for k in self.open if k[0] == d and k[1] not in holding]:
                del self.open[key]
            for a in holding:
                self.open.setdefault((d, a), self.day)

    def post(self, path, token, body, key):
        self.day = max(self.day, body["day"])
        parts = path.strip("/").split("/")
        name = f"{body.get('ecosystem', 'plain')}/{body.get('package')}"
        if path == "/releases":
            self.releases.setdefault(name, []).append(body["version"])
            return 201, {}
        if path == "/yanks":
            self.yanked.setdefault(name, []).append(body["version"])
            return 200, {}
        if path == "/freezes":
            self.freezes.setdefault(body["deployment_id"], []).append((body["from"], body["until"]))
            return 201, {}
        if path == "/advisories":
            self.adv[body["advisory_id"]] = dict(body, key=name, exploited_day=None)
            self.settle([d for d, x in self.deps.items() if name in x["running"]])
            return 201, {}
        if parts[0] == "deployments" and parts[-1] == "scans":
            self.deps[parts[1]]["running"] = {
                f"{p.get('ecosystem', 'plain')}/{p['package']}": p["version"]
                for p in body["packages"]}
            self.settle([parts[1]])
            return 200, {}
        return super().post(path, token, body, key)

    def plan(self, day, slots):
        ranked = []
        for (d, a), opened in self.open.items():
            dep, adv = self.deps[d], self.adv[a]
            if day % 7 in dep["windows"] and not any(
                    x <= day <= y for x, y in self.freezes.get(d, ())):
                w = w2.weight(dep["criticality"], adv["severity"], adv["exploited_day"], day,
                              w2.fix_by(opened, adv["severity"]))
                ranked.append((-w, d, a))
        out, done, groups, used = [], set(), set(), 0
        for _, d, a in sorted(ranked):
            adv = self.adv[a]
            name = adv["key"]
            eco, package = name.split("/")
            if (d, name) in done:
                continue
            running = w2.order(eco, self.deps[d]["running"][name])
            gone = {w2.order(eco, v) for v in self.yanked.get(name, ())}
            targets = sorted((w2.order(eco, v), v) for v in self.releases.get(name, ()))
            for at, v in targets:
                if at <= running or at in gone or w2.inside(eco, v, adv["ranges"]):
                    continue
                shared = eco != "plain" and (name, at) in groups
                if used + (not shared) <= slots:
                    used += not shared
                    groups.add((name, at))
                    done.add((d, name))
                    out.append({"deployment_id": d, "ecosystem": eco, "package": package,
                                "version": v})
                    break
        return out

    def get(self, path, token, **params):
        rows = []
        for (d, a), opened in sorted(self.open.items()):
            adv = self.adv[a]
            eco, package = adv["key"].split("/")
            due = w2.fix_by(opened, adv["severity"])
            rows.append({"deployment_id": d, "advisory_id": a, "ecosystem": eco, "package": package,
                         "version": self.deps[d]["running"][adv["key"]], "opened_day": opened,
                         "fix_by": due, "exploited": adv["exploited_day"] is not None,
                         "overdue": self.day > due})
        return {"exposures": rows, "has_more": False}


def main():
    seeds = [int(a) for a in sys.argv[1:]] or [1, 2, 3]
    base = os.environ.get("BASE_URL", "http://127.0.0.1:18080")
    ratios, broke = [], 0
    for seed in seeds:
        quarter = w2.make_quarter(seed)
        ref = w2.World(quarter, Reference()).play().loss
        service = w2.Http(base)
        try:
            world = w2.World(quarter, service)
            loss = world.play().loss
            w2.audit(world)
            ratios.append(loss / ref)
            print(f"seed {seed}: policy {ref}  service {loss}  change {100 * (loss / ref - 1):+.1f}%"
                  f"  slowest {service.slowest:.3f}s", flush=True)
        except Exception as error:
            broke += 1
            print(f"seed {seed}: BROKE {type(error).__name__}: {str(error)[:600]}", flush=True)
        finally:
            service.close()
    better = not broke and ratios and all(r < 1 for r in ratios)
    print("ROW 100:", "PASS" if better else "FAIL",
          f"mean change {100 * (sum(ratios) / max(1, len(ratios)) - 1):+.1f}%")
    return 0 if better else 1


if __name__ == "__main__":
    sys.exit(main())
