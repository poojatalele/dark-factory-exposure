"""Row 61: quarter loss of the service against a reference model of the §14 starting policy.

The supplied stage-1 simulator (test/world_1.py) plays seeded quarters against (a) this in-memory
§14 reference and (b) the service; same quarter, so losses compare directly.
Usage: BASE_URL=... <venv python> baseline.py SEED... [--largest]
Env WORLD_DIR is the directory holding world_1.py."""
import os
import sys

sys.path.insert(0, os.environ.get(
    "WORLD_DIR",
    "/Users/poojatalele/dark-factory/starfield-buildathon-2026/challenges/exposure/test"))
sys.dont_write_bytecode = True
import world_1 as w  # noqa: E402


class Reference:
    """Just enough of the API for the simulator, planning exactly as spec §14 says."""

    def reset(self, body):
        self.deps = {d["deployment_id"]: dict(d, running={}) for d in body["deployments"]}
        self.releases, self.adv, self.open, self.day = {}, {}, {}, 0

    def settle(self, dep_ids):
        for d in dep_ids:
            running = self.deps[d]["running"]
            holding = {a: x for a, x in self.adv.items()
                       if x["package"] in running and w.inside(running[x["package"]], x["ranges"])}
            for key in [k for k in self.open if k[0] == d and k[1] not in holding]:
                del self.open[key]
            for a in holding:
                self.open.setdefault((d, a), self.day)

    def post(self, path, token, body, key):
        self.day = max(self.day, body["day"])
        parts = path.strip("/").split("/")
        if path == "/releases":
            self.releases.setdefault(body["package"], set()).add(body["version"])
            return 201, {}
        if path == "/advisories":
            self.adv[body["advisory_id"]] = dict(body, published_day=body["day"], exploited_day=None)
            self.settle([d for d, x in self.deps.items() if body["package"] in x["running"]])
            return 201, {}
        if parts[0] == "advisories":
            self.adv[parts[1]]["exploited_day"] = body["day"]
            return 200, {}
        if parts[0] == "deployments" and parts[2] == "scans":
            self.deps[parts[1]]["running"] = {p["package"]: p["version"] for p in body["packages"]}
            self.settle([parts[1]])
            return 200, {}
        if parts[0] == "deployments":
            self.deps[parts[1]].update({k: v for k, v in body.items() if k != "day"})
            return 200, {}
        if path == "/tokens":
            return 200, {}
        return 201, {"plan": {"day": body["day"], "slots": body["slots"],
                              "upgrades": self.plan(body["day"], body["slots"])}}

    def plan(self, day, slots):
        ranked = []
        for (d, a), opened in self.open.items():
            dep, adv = self.deps[d], self.adv[a]
            running = dep["running"][adv["package"]]
            targets = [v for v in self.releases.get(adv["package"], ())
                       if w.version(v) > w.version(running) and not w.inside(v, adv["ranges"])]
            if day % 7 in dep["windows"] and targets:
                weight = w.weight(dep["criticality"], adv["severity"], adv["exploited_day"], day,
                                  w.fix_by(opened, adv["severity"]))
                ranked.append((-weight, d, a, adv["package"], min(targets, key=w.version)))
        out, done = [], set()
        for _, d, _, p, v in sorted(ranked):
            if len(out) >= slots:
                break
            if (d, p) not in done:
                done.add((d, p))
                out.append({"deployment_id": d, "package": p, "version": v})
        return out

    def get(self, path, token, **params):
        rows = []
        for (d, a), opened in sorted(self.open.items()):
            adv = self.adv[a]
            due = w.fix_by(opened, adv["severity"])
            rows.append({"deployment_id": d, "advisory_id": a, "package": adv["package"],
                         "version": self.deps[d]["running"][adv["package"]], "opened_day": opened,
                         "fix_by": due, "exploited": adv["exploited_day"] is not None,
                         "overdue": self.day > due})
        return {"exposures": rows, "has_more": False}


def main():
    largest = "--largest" in sys.argv
    seeds = [int(a) for a in sys.argv[1:] if not a.startswith("-")] or [1, 2, 3, 4, 5]
    base = os.environ.get("BASE_URL", "http://127.0.0.1:18080")
    ratios, broke = [], 0
    for seed in seeds:
        quarter = w.make_quarter(seed, **(w.largest() if largest else {}))
        ref = w.World(quarter, Reference()).play().loss
        service = w.Http(base)
        try:
            world = w.World(quarter, service)
            loss = world.play().loss
            w.audit(world)
            ratios.append(loss / ref)
            print(f"seed {seed}: §14 {ref}  service {loss}  change {100 * (loss / ref - 1):+.1f}%"
                  f"  slowest {service.slowest:.3f}s calls {service.calls}", flush=True)
        except Exception as error:  # report and go on to the next seed
            broke += 1
            print(f"seed {seed}: BROKE {type(error).__name__}: {str(error)[:600]}", flush=True)
        finally:
            service.close()
    better = not broke and ratios and all(r < 1 for r in ratios)
    print("ROW 61:", "PASS" if better else "FAIL",
          f"mean change {100 * (sum(ratios) / max(1, len(ratios)) - 1):+.1f}%")
    return 0 if better else 1


if __name__ == "__main__":
    sys.exit(main())
