"""Row 183: quarter loss of the service against a reference model of the stage-4 starting policy.
usage: BASE_URL=... <venv python> baseline4.py SEED...   (PROFILES=... limits the profiles)"""
import os
import sys

import baseline3 as b3
import world_2 as w2
import world_4 as w4
from model_s4 import Model


class Reference(b3.Reference):
    def reset(self, body):
        super().reset(body)
        self.model = Model(None, [(d["deployment_id"], d["team_id"], d["criticality"], d["windows"])
                                  for d in body["deployments"]])

    def post(self, path, token, body, key):
        parts = path.strip("/").split("/")
        eco = body.get("ecosystem", "plain")
        data = dict(body)
        if path == "/releases":
            kind = "release"
            data.update(eco=eco, requires=body.get("requires", []))
            name = f"{eco}/{body['package']}"
            self.releases.setdefault(name, []).append(body["version"])
            self.wants.setdefault(name, []).append(
                (w2.order(eco, body["version"]),
                 [(f"{eco}/{r['package']}", r["range"]) for r in body.get("requires", [])]))
        elif path == "/yanks":
            kind = "yank"
            self.yanked.setdefault(f"{eco}/{body['package']}", []).append(body["version"])
        elif path == "/freezes":
            kind = "freeze"
            self.freezes.setdefault(body["deployment_id"], []).append((body["from"], body["until"]))
        elif path == "/advisories":
            kind = "advisory"
            data.update(eco=eco)
        elif path == "/acceptances":
            kind = "accept"
        elif path == "/plans":
            kind = "plan"
        elif parts[0] == "advisories":
            kind = {"exploited": "flag", "amendments": "amend", "withdrawal": "withdraw"}[parts[2]]
            data.update(advisory_id=parts[1])
        elif parts[0] == "deployments" and parts[2] == "scans":
            kind = "scan"
            data = {"day": body["day"], "deployment_id": parts[1], "running": {
                (p.get("ecosystem", "plain"), p["package"]): p["version"] for p in body["packages"]}}
        elif parts[0] == "deployments":
            kind = "change"
            data.update(deployment_id=parts[1])
        else:
            return 200, {}
        self.model.add(kind, data)
        if kind == "plan":
            return 201, {"plan": {"day": body["day"], "slots": body["slots"],
                                  "upgrades": self.plan(body["day"], body["slots"])}}
        return (200 if kind in ("flag", "amend", "withdraw", "change", "scan", "yank") else 201), {}

    def plan(self, day, slots):
        s = self.model.state(day)
        self.deps = {d: {"criticality": s["crit"][d], "windows": s["windows"][d], "running": {
            f"{e}/{p}": v for (e, p), v in s["running"].get(d, {}).items()}}
            for d in self.model.deployments}
        self.adv = {a: {"key": f"{x['eco']}/{x['package']}", "ranges": x["ranges"],
                        "severity": x["severity"], "exploited_day": s["flags"].get(a)}
                    for a, x in s["advisories"].items()}
        self.open = {k: opened for k, opened in s["held"].items()
                     if self.model.until(s, *k) is None}
        return super().plan(day, slots)

    def get(self, path, token, **params):
        s = self.model.state()
        rows = self.model.rows(s)
        if path == "/exposures":
            return {"exposures": rows, "has_more": False}
        raise KeyError(path)


def main():
    seeds = [int(a) for a in sys.argv[1:]] or [1, 2, 3]
    base = os.environ.get("BASE_URL", "http://127.0.0.1:18080")
    broke, worse = 0, 0
    for profile in os.environ.get("PROFILES", " ".join(w4.PROFILES)).split():
        for seed in seeds:
            quarter = w4.make_quarter(seed, profile=profile)
            ref = w4.World(quarter, Reference()).play().loss
            print(f"{profile} seed {seed}: policy {ref}", flush=True)
            service = w2.Http(base)
            try:
                world = w4.World(quarter, service)
                loss = world.play().loss
                w4.audit(world)
                worse += loss >= ref
                print(f"{profile} seed {seed}: policy {ref}  service {loss}  change "
                      f"{100 * (loss / ref - 1):+.1f}%  slowest {service.slowest:.3f}s", flush=True)
            except Exception as error:
                broke += 1
                print(f"{profile} seed {seed}: BROKE {type(error).__name__}: {str(error)[:600]}",
                      flush=True)
            finally:
                service.close()
    print("ROW 183:", "PASS" if not broke and not worse else "FAIL", f"broke {broke} worse {worse}")
    return 0 if not broke and not worse else 1


if __name__ == "__main__":
    sys.exit(main())
