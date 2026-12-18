"""Regression (row 321): stage-1..3 suites with new stage-4 fields ignored."""
import sys, os
d = os.path.dirname(os.path.abspath(__file__))
for s in ("stage-3", "stage-2", "stage-1"): sys.path.insert(0, os.path.join(d, "..", s))
import lib, test_core, test_s2, test_s3
IGN = ("ecosystem", "requires", "via", "accepted_until", "amended_day", "withdrawn_day")
def strip(x):
    if isinstance(x, dict): return {k: strip(v) for k, v in x.items() if k not in IGN}
    if isinstance(x, list): return [strip(v) for v in x]
    if isinstance(x, tuple): return tuple(strip(v) for v in x)
    return x
def eq2(got, want, what=""):
    if isinstance(got, set) and isinstance(want, set): got = got - set(IGN); want = want - set(IGN)
    if strip(got) != strip(want): raise lib.Fail("%s: got %r want %r" % (what, got, want))
for m in (test_core, test_s2, test_s3): m.eq = eq2
bad = lib.run(test_core) + lib.run(test_s2) + lib.run(test_s3)
sys.exit(1 if bad else 0)
