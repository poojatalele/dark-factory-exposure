"""Row 139: quarter loss of the service against a reference model of the stage-3 starting policy.
usage: BASE_URL=... <venv python> baseline3.py SEED...   (every seed on all three profiles)"""
import os
import sys

import baseline2 as b2
import world_2 as w2
import world_3 as w3


class Reference(b2.Reference):
    def reset(self, body):
        super().reset(body)
        self.wants = {}

    def post(self, path, token, body, key):
        if path == "/releases":
            name = f"{body.get('ecosystem', 'plain')}/{body['package']}"
            eco = name.split("/")[0]
            self.wants.setdefault(name, []).append(
                (w2.order(eco, body["version"]),
                 [(f"{eco}/{r['package']}", r["range"]) for r in body.get("requires", [])]))
        return super().post(path, token, body, key)

    def needs(self, name, v):
        at = w2.order(name.split("/")[0], v)
        return next((w for made, w in self.wants.get(name, ()) if made == at), [])

    def allowed(self, running, moved):
        after = {**running, **moved}
        return all(w3.holds(dep.split("/")[0], after.get(dep), wanted)
                   for name, v in after.items() for dep, wanted in self.needs(name, v)
                   if name in moved or dep in moved)

    def plan(self, day, slots):
        ranked = []
        for (d, a), opened in self.open.items():
            dep, adv = self.deps[d], self.adv[a]
            if day % 7 in dep["windows"] and not any(
                    x <= day <= y for x, y in self.freezes.get(d, ())):
                w = w2.weight(dep["criticality"], adv["severity"], adv["exploited_day"], day,
                              w2.fix_by(opened, adv["severity"]))
                ranked.append((-w, d, a))
        ranked = [(d, a) for _, d, a in sorted(ranked)]
        chosen = {}        # (deployment, key) -> version, in the order added
        cache = {}

        def cost(extra):
            all_ = {**chosen, **extra}
            shared = {(k, w2.order(k.split("/")[0], v)) for (_, k), v in all_.items()
                      if not k.startswith("plain/")}
            return len(shared) + sum(k.startswith("plain/") for _, k in all_)

        def newer(d, name):
            if (d, name) not in cache:
                eco = name.split("/")[0]
                have = w2.order(eco, self.deps[d]["running"][name])
                gone = {w2.order(eco, v) for v in self.yanked.get(name, ())}
                cache[(d, name)] = [v for at, v in sorted(
                    (w2.order(eco, v), v) for v in self.releases.get(name, ()))
                    if at > have and at not in gone]
            return cache[(d, name)]

        def closers(d, a):
            adv = self.adv[a]
            return [v for v in newer(d, adv["key"])
                    if not w2.inside(adv["key"].split("/")[0], v, adv["ranges"])]

        def mine(d):
            return {k: v for (x, k), v in chosen.items() if x == d}

        def walk():
            added = False
            for d, a in ranked:
                name = self.adv[a]["key"]
                if (d, name) in chosen:
                    continue
                for v in closers(d, a):
                    if cost({(d, name): v}) <= slots and \
                            self.allowed(self.deps[d]["running"], {**mine(d), name: v}):
                        chosen[(d, name)] = v
                        added = True
                        break
            return added

        def smallest(d, a):
            running, planned = self.deps[d]["running"], mine(d)
            best, seen = [None], set()

            def search(extra):
                key = frozenset(extra.items())
                if key in seen or (best[0] is not None and len(extra) >= len(best[0])):
                    return
                seen.add(key)
                if cost({(d, k): v for k, v in extra.items()}) > slots:
                    return
                moved = {**planned, **extra}
                after = {**running, **moved}
                for name, v in after.items():
                    for dep, wanted in self.needs(name, v):
                        eco = dep.split("/")[0]
                        if (name in moved or dep in moved) and \
                                not w3.holds(eco, after.get(dep), wanted):
                            for package, ok_ in ((dep, lambda u: w3.holds(eco, u, wanted)),
                                                 (name, lambda u: True)):
                                if package in running and (d, package) not in chosen \
                                        and package not in extra:
                                    for u in newer(d, package):
                                        if ok_(u):
                                            search({**extra, package: u})
                            return
                best[0] = dict(extra)

            name = self.adv[a]["key"]
            for v in closers(d, a):
                search({name: v})
            return best[0]

        while True:
            while walk():
                pass
            for d, a in ranked:
                if (d, self.adv[a]["key"]) in chosen:
                    continue
                found = smallest(d, a)
                if found:
                    chosen.update({(d, k): v for k, v in found.items()})
                    break
            else:
                break
        return [{"deployment_id": d, "ecosystem": k.split("/")[0], "package": k.split("/")[1],
                 "version": v} for (d, k), v in chosen.items()]

    def get(self, path, token, **params):
        body, via = super().get(path, token, **params), {}
        for row in body["exposures"]:
            d = row["deployment_id"]
            if d not in via:
                via[d] = w3.tops(self.deps[d]["running"], self.needs)
            row["via"] = via[d][f"{row['ecosystem']}/{row['package']}"]
        return body


def main():
    seeds = [int(a) for a in sys.argv[1:]] or [1, 2, 3]
    base = os.environ.get("BASE_URL", "http://127.0.0.1:18080")
    broke, worse = 0, 0
    for profile in os.environ.get("PROFILES", " ".join(w3.PROFILES)).split():
        for seed in seeds:
            quarter = w3.make_quarter(seed, profile=profile)
            ref = w3.World(quarter, Reference()).play().loss
            service = w2.Http(base)
            try:
                world = w3.World(quarter, service)
                loss = world.play().loss
                w3.audit(world)
                worse += loss >= ref
                print(f"{profile} seed {seed}: policy {ref}  service {loss}  change "
                      f"{100 * (loss / ref - 1):+.1f}%  slowest {service.slowest:.3f}s", flush=True)
            except Exception as error:
                broke += 1
                print(f"{profile} seed {seed}: BROKE {type(error).__name__}: {str(error)[:600]}",
                      flush=True)
            finally:
                service.close()
    print("ROW 139:", "PASS" if not broke and not worse else "FAIL", f"broke {broke} worse {worse}")
    return 0 if not broke and not worse else 1


if __name__ == "__main__":
    sys.exit(main())
