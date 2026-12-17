"""Stage-1 regression (row 128): the stage-1 core suite, with 'ecosystem' fields (new in stage 2) ignored in equality checks.
Requires the ecosystem field to be present where the stage-2 spec demands it (checked in test_s2.py)."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "stage-1"))
import lib, test_core
def strip(x):
    if isinstance(x, dict): return {k: strip(v) for k, v in x.items() if k != "ecosystem"}
    if isinstance(x, list): return [strip(v) for v in x]
    if isinstance(x, tuple): return tuple(strip(v) for v in x)
    return x
def eq2(got, want, what=""):
    if strip(got) != strip(want): raise lib.Fail("%s: got %r want %r" % (what, got, want))
test_core.eq = eq2
sys.exit(1 if lib.run(test_core, sys.argv[1] if len(sys.argv) > 1 else None) else 0)
