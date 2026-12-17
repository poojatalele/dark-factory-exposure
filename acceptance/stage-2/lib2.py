import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "stage-1"))
from lib import *
ECOS = ["plain", "wren", "heron", "crane"]

def rel2(eco, p, v, day=0):
    b = {"package": p, "version": v, "day": day}
    if eco is not None: b["ecosystem"] = eco
    return post("/releases", FEED, b)
def adv2(i, eco, p, ranges, sev=50, lik=100, day=0):
    b = {"advisory_id": i, "package": p, "ranges": ranges, "severity": sev, "likelihood": lik, "day": day}
    if eco is not None: b["ecosystem"] = eco
    return post("/advisories", FEED, b)
def scan2(d, pk, day):
    """pk: list of (eco|None, pkg, version)"""
    ent = []
    for e, p, v in pk:
        x = {"package": p, "version": v}
        if e is not None: x["ecosystem"] = e
        ent.append(x)
    return post("/deployments/%s/scans" % d, SCAN, {"day": day, "packages": ent})
def yank(eco, p, v, day, tok=FEED, key="auto"):
    b = {"package": p, "version": v, "day": day}
    if eco is not None: b["ecosystem"] = eco
    return post("/yanks", tok, b, key=key)
def freeze(d, fr, un, day, tok=OPS, key="auto"):
    return post("/freezes", tok, {"deployment_id": d, "from": fr, "until": un, "day": day}, key=key)
def plan(day, slots, key="auto"):
    return post("/plans", OPS, {"day": day, "slots": slots}, key=key)
def upg(r):
    b = r[1] if isinstance(r, tuple) else r
    return [(u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in b["plan"]["upgrades"]]
