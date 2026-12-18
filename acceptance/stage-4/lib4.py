import sys, os
_d = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_d, "..", "stage-3"))
from lib3 import *
import ref3
from ref3 import K

def amend(i, day, ranges=None, severity=None, tok=FEED, key="auto", raw=None):
    b = {"day": day}
    if ranges is not None: b["ranges"] = ranges
    if severity is not None: b["severity"] = severity
    return post("/advisories/%s/amendments" % i, tok, b, key=key)
def withdraw(i, day, tok=FEED, key="auto"): return post("/advisories/%s/withdrawal" % i, tok, {"day": day}, key=key)
def flag(i, day, since=None, tok=FEED, key="auto"):
    b = {"day": day}
    if since is not None: b["since"] = since
    return post("/advisories/%s/exploited" % i, tok, b, key=key)
def accept(d, a, until, day, tok=OPS, key="auto"):
    return post("/acceptances", tok, {"deployment_id": d, "advisory_id": a, "until": until, "day": day}, key=key)
def getx(path, tok=OPS): return call("GET", path, tok)
