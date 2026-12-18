"""Max volume: stage-3 perf script, then known/late-scan timing. PORT=.. python3 perf4.py"""
import sys, os, time, runpy
d = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(d, "..", "stage-3")); os.chdir(os.path.join(d, "..", "stage-3"))
g = runpy.run_path("perf3.py")
from lib4 import *
def lat(f):
    t = time.time(); r = f(); return time.time() - t, r
for label, f in [("as_of+known exposures", lambda a: call("GET", "/exposures?limit=500&as_of=%d&known=%d" % (a, min(180, a + 20)), OPS)),
                 ("as_of+known summary", lambda a: call("GET", "/summary?as_of=%d&known=%d" % (a, min(180, a + 20)), OPS))]:
    r = [lat(lambda a=a: f(a)) for a in (0, 60, 120, 170)]; print(label, ["%.3f %s" % (x[0], x[1][0]) for x in r])
for i in range(4):
    t = time.time(); r = scan2("d%03d" % i, [("plain", "pkg0", "1.3.0")], 170 + i); r2 = scan2("d%03d" % (i + 10), [("plain", "pkg0", "1.4.0")], 168); print("scan %.3fs late scan %.3fs" % (time.time() - t, 0), r[0], r2[0])
t = time.time(); r = accept("d000", "A0", 300, 181) ; print("accept %.3fs" % (time.time() - t), r[0])
