"""Regression (row 218): stage-2 suite and stage-1 core suite with the new stage-3 fields (requires, via) and ecosystem ignored in equality checks."""
import sys, os
d = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(d, "..", "stage-2")); sys.path.insert(0, os.path.join(d, "..", "stage-1"))
import lib, test_core, test_s2
def strip(x):
    if isinstance(x, dict): return {k: strip(v) for k, v in x.items() if k not in ("ecosystem", "requires", "via")}
    if isinstance(x, list): return [strip(v) for v in x]
    if isinstance(x, tuple): return tuple(strip(v) for v in x)
    return x
def eq2(got, want, what=""):
    if isinstance(got, set) and isinstance(want, set): got = got - {"via", "requires"}; want = want - {"via", "requires"}
    if strip(got) != strip(want): raise lib.Fail("%s: got %r want %r" % (what, got, want))
test_core.eq = eq2; test_s2.eq = eq2
bad = lib.run(test_core) + lib.run(test_s2)
sys.exit(1 if bad else 0)
