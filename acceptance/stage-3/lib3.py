import sys, os
_d = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_d, "..", "stage-2"))
from lib2 import *
import ref2

def rel3(eco, p, v, day=0, requires=None, key="auto"):
    b = {"package": p, "version": v, "day": day}
    if eco is not None: b["ecosystem"] = eco
    if requires is not None: b["requires"] = requires
    return post("/releases", FEED, b, key=key)
def req(p, lo=None, hi=None): return {"package": p, "range": {"introduced": lo, "fixed": hi}}
def exps_asof(q="", tok=OPS): return call("GET", "/exposures" + q, tok)
